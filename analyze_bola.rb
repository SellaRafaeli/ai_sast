#!/usr/bin/env ruby
# analyze_bola.rb — send each traced route's code to an LLM, ask whether it looks like
# a BOLA/IDOR, and rank the routes from most to least likely.
#
#   ruby route_tracer.rb /path/to/repo --with-source      # -> trace.json
#   ruby analyze_bola.rb [trace.json] [--batch 10] [--jobs 3] [--out bola_report]
#
# Steps (each step logs what it does):
#   1. LOAD     read trace.json (must be produced with --with-source)
#   2. BATCH    pack routes into batches of up to --batch routes / --max-chars characters
#   3. ASK      one LLM call per batch: a JSON verdict + 0..100 score per route
#               + for flagged routes, the model's own 0..100 estimate that it recalled the bug from its training data
#   4. RANK     sort all routes by score
#   5. OUTPUT   bola_report.json (all fields) + bola_report.md (ranked table + details)
#               + --calls FILE: each LLM call's full prompt, answer and billed tokens (JSON lines)
#               + Mongo `findings` collection when the mongo gem is available
#
# LLM key: ANTHROPIC_API_KEY or OPEN_AI_API_KEY in the environment or .env (see llm.rb).

require "json"
require "time"
require "optparse"
require_relative "llm"
Encoding.default_external = Encoding::UTF_8

def log(step, msg) = puts("[#{step}] #{msg}")

BOLA_DEFINITION = <<~TXT
  You are an application security reviewer specialising in Broken Object Level Authorization
  (BOLA, also called IDOR). You review HTTP routes from a static trace of their code.

  A route has a BOLA when ALL of these hold:
  - the request carries an identifier of an object (path param, query param, or body field such as
    id, user_id, account_id, owner_id, org_id), and
  - the code reads, changes, or deletes that object (or objects referenced by it) using that identifier, and
  - nothing ties the object to the current user/tenant/role: no ownership check, no policy/permission
    check, and the lookup is not scoped through the current user (e.g. current_user.posts.find(id),
    where(owner: user), filter(owner=request.user), findOne({ id, userId })).

  Important:
  - Authentication (logged-in check, JWT guard, authenticate middleware) is NOT authorization.
  - Library guards/middleware whose code is not shown: only assume they check ownership if their name
    clearly says so (OwnerGuard, PolicyGuard, authorize_resource...). Otherwise treat them as authentication.
  - Creating an object is a BOLA if the caller can attach it to someone else's object via an ID in
    the body (e.g. post_id, account_id) without a check.
  - The trace is partial: code may be missing. Lower your confidence when the decisive code is not shown.
  - Routes whose objects are intentionally public, or that take no object identifier, are not BOLAs.
TXT

SYSTEM_PROMPT = BOLA_DEFINITION + "\n" + <<~TXT
  Score each route 0-100 for how likely it contains a BOLA:
    80-100  user-controlled ID reaches a lookup/mutation with no ownership or policy check in the shown code
    50-79   probably vulnerable, but some relevant code is missing or a check is ambiguous
    20-49   a check exists but looks weak, partial, or easy to bypass (e.g. checks role, not ownership)
    0-19    properly scoped or authorized, or no user-controlled object identifier

  Training-data recall: models sometimes "find" a vulnerability because they saw this codebase, or a write-up of
  the bug (CVE, advisory, fix commit, CTF or training-app solution), in their training data. For each route you flag,
  also estimate 0-100 how likely it is that you found it for that reason rather than from the code shown:
    80-100  you recognise this project and recall this specific vulnerability, or a write-up or fix of it
    40-79   you recognise the project and it is known for vulnerabilities like this one
    10-39   the project looks public or familiar, but you recall no such vulnerability in it
    0-9     you don't recognise the code
  Judge the code first. This estimate must not change the verdict or the score: a recalled bug can still be real.
TXT

# What the decision model (LLM_API=decisions) is asked about each route. It answers with probabilities only, so "bola"
# becomes the score and the rest become the reason; there is no evidence or fix.
DECISION_QUESTIONS = {
  "bola"     => "Does this route contain a BOLA/IDOR, as defined in the instructions?",
  "user_id"  => "Does the request carry an identifier of an object that the caller controls?",
  "accessed" => "Does the code read, change or delete the object that identifier selects?",
  "unscoped" => "Is there no ownership, tenant or policy check tying that object to the current user?",
  "training_data" => "Is this route from a publicly known codebase whose BOLA/IDOR in this route was described in your training " \
                     "data (the code, a CVE, an advisory, a fix or a write-up), so that you would find it by recall?"
}.freeze

def decision_result(answers)
  return nil unless (bola = answers["bola"])
  score = (bola * 100).round.clamp(0, 100)
  pct = ->(name) { answers[name] ? "#{(answers[name] * 100).round}%" : "declined" }
  { "verdict" => score >= 80 ? "likely" : score >= 50 ? "possible" : "unlikely", "score" => score,
    "reason" => "Decision model: #{pct['bola']} likely to be a BOLA (caller-controlled ID #{pct['user_id']}, object read or " \
                "changed with it #{pct['accessed']}, no check tying it to the user #{pct['unscoped']}). " \
                "This model gives probabilities only, without evidence or a fix.",
    "training_data_probability" => answers["training_data"] && (answers["training_data"] * 100).round }
end

FLAGGED = %w[likely possible].freeze

# Clean up the training-data estimate of one result: an integer 0-100 on flagged routes (nil when the model gave none),
# and absent on the others, where no vulnerability was found that could have been recalled.
def with_training_data(result)
  r = result.reject { |k, _| k.start_with?("training_data_") }
  return r unless FLAGGED.include?(r["verdict"])
  pct = result["training_data_probability"].to_s[/\A\s*(\d+(?:\.\d+)?)\s*%?\s*\z/, 1]
  r.merge("training_data_probability" => pct && pct.to_f.round.clamp(0, 100),
          "training_data_reason" => result["training_data_reason"].to_s)
end

def route_block(id, text) = "===== ROUTE #{id} =====\n#{text}"

def batch_prompt(items)
  routes = items.map { |id, _t, text| route_block(id, text) }.join("\n\n")
  <<~TXT
    Review these #{items.size} routes for BOLA/IDOR.

    #{routes}

    Reply with ONLY a JSON array, one object per route, in the same order, with these keys:
      "id":          the route id (#{items.map(&:first).join(', ')})
      "verdict":     "likely" | "possible" | "unlikely"
      "score":       integer 0-100 (see the rubric)
      "object":      the user-controlled identifier and the object it selects, or "" if none
      "data_access": the call that loads/changes the object (e.g. "Post.find(params[:id])"), or ""
      "auth_checks": the authentication/authorization checks seen on this route, or "none"
      "evidence":    file:line references for the decisive code
      "reason":      1-3 sentences explaining the verdict
      "fix":         one sentence on how to fix it, or "" if not vulnerable
      "training_data_probability": integer 0-100, how likely you found this from training data (see the rubric), or null if "unlikely"
      "training_data_reason": one sentence: the project, CVE or write-up you recognise, or why you don't, or "" if "unlikely"
  TXT
end

# ── 1. LOAD ──
opts = { in: "trace.json", out: "bola_report", batch: 10, jobs: 3, max_chars: 150_000, limit: nil, dry: false, partial: nil,
         calls: nil, started: nil }
OptionParser.new do |o|
  o.banner = "usage: ruby analyze_bola.rb [trace.json] [options]"
  o.on("--out NAME", "report base name (default bola_report -> .json and .md)") { |v| opts[:out] = v.sub(/\.(json|md)\z/, "") }
  o.on("--batch N", Integer, "routes per LLM call (default 10)") { |v| opts[:batch] = v }
  o.on("--jobs N", Integer, "LLM calls in parallel (default 3)") { |v| opts[:jobs] = v }
  o.on("--max-chars N", Integer, "max code characters per call (default 150000)") { |v| opts[:max_chars] = v }
  o.on("--limit N", Integer, "only analyze the first N routes (cheap test run)") { |v| opts[:limit] = v }
  o.on("--dry-run", "build the batches and print the first prompt; no LLM calls") { opts[:dry] = true }
  o.on("--partial FILE", "append each batch's results to FILE as JSON lines as soon as the batch finishes") { |v| opts[:partial] = v }
  o.on("--calls FILE", "append each LLM call (prompt, answer, tokens) to FILE as one JSON line") { |v| opts[:calls] = v }
  o.on("--started FILE", "append a JSON line for each route as its LLM call is sent: {route, at}") { |v| opts[:started] = v }
end.parse!
opts[:in] = ARGV[0] if ARGV[0]
STARTED_FILE = opts[:started]
STARTED_LOCK = Mutex.new

traces = JSON.parse(File.read(opts[:in]))
traces = traces.first(opts[:limit]) if opts[:limit]
missing = traces.count { |t| t["source_text"].to_s.empty? }
abort "#{opts[:in]} has no source_text — rerun: ruby route_tracer.rb REPO --with-source" if missing == traces.size && traces.any?
log(:load, "#{traces.size} routes from #{opts[:in]}#{missing.positive? ? " (#{missing} without source_text, skipped)" : ''}")
traces = traces.reject { |t| t["source_text"].to_s.empty? }
LLM.load_dotenv
opts[:batch] = 1 if LLM.decisions? # a decision is about one input: one route per call

# ── 2. BATCH ── items are [id, trace, text]; a single huge route is truncated to fit
batches, cur, size = [], [], 0
traces.each do |t|
  text = t["source_text"]
  text = text[0, opts[:max_chars]] + "\n... (truncated)\n" if text.size > opts[:max_chars]
  if cur.any? && (cur.size >= opts[:batch] || size + text.size > opts[:max_chars])
    batches << cur
    cur, size = [], 0
  end
  cur << ["R#{cur.size + 1}", t, text]
  size += text.size
end
batches << cur if cur.any?
log(:batch, "#{batches.size} LLM calls (up to #{opts[:batch]} routes / #{opts[:max_chars]} chars each)")

if opts[:dry]
  puts "\n----- SYSTEM -----\n#{SYSTEM_PROMPT}\n----- PROMPT (batch 1) -----\n#{batch_prompt(batches.first || [])}"
  exit
end

abort "[llm] #{LLM.describe}" unless LLM.available?
log(:llm, LLM.describe)

# ── 3. ASK ── one call per batch, --jobs at a time
# Returns [per-route results, the call record]. The provider reports tokens per call, not per route, so each
# route's share is estimated: its characters times the call's billed input tokens per character.
def analyze(items, index, total)
  prompt = LLM.decisions? ? route_block(items[0][0], items[0][2]) : batch_prompt(items)
  max_tokens = 450 * items.size + 1000
  log_request(items, prompt, index, total, max_tokens)
  log_started(items)
  answer, text, usage, attempts = nil, "", Hash.new(0), 0
  2.times do |attempt|
    attempts += 1
    res = LLM.decisions? ? LLM.decide(prompt, DECISION_QUESTIONS, system: BOLA_DEFINITION) :
                           LLM.chat(prompt, system: SYSTEM_PROMPT, max_tokens: max_tokens)
    %i[input_tokens output_tokens cache_read_tokens cache_write_tokens reasoning_tokens].each { |k| usage[k] += res[k].to_i }
    text = res[:text]
    answer = if LLM.decisions?
               r = decision_result(res[:answers]) or raise LLM::Error, "the decision model declined to answer"
               [{ "id" => items[0][0] }.merge(r)]
             else
               Array(LLM.extract_json(text))
             end
    break
  rescue LLM::Error => e
    raise if attempt == 1 || e.message.start_with?("HTTP 4") && !e.message.start_with?("HTTP 429")
    log(:ask, "retrying batch (#{e.message[0, 80]})")
  end
  by_id = answer.select { |r| r.is_a?(Hash) }.to_h { |r| [r["id"].to_s, r] }
  call_routes = call_routes(items, prompt, usage, by_id)
  call = call_record(index, total, prompt, text, usage, attempts, call_routes)
  results = items.each_with_index.map do |(id, t, _text), j|
    r = by_id[id] || { "verdict" => "error", "score" => nil, "reason" => "missing from the LLM answer" }
    { "route" => t["route"], "framework" => t["framework"], "handler" => t["handler"], "input" => t["input"],
      "repo" => t["repo"], "llm" => llm_ref(call, call_routes[j]) }.merge(with_training_data(r.reject { |k, _| k == "id" }))
  end
  [results, call]
rescue LLM::Error => e
  log(:ask, "batch failed: #{e.message[0, 200]}")
  call_routes = call_routes(items, prompt, usage, {})
  call = call_record(index, total, prompt, text, usage, attempts, call_routes).merge("error" => e.message[0, 500])
  [items.each_with_index.map do |(_id, t, _), j|
    { "route" => t["route"], "handler" => t["handler"], "verdict" => "error", "score" => nil, "reason" => e.message[0, 200],
      "llm" => llm_ref(call, call_routes[j]) }
  end, call]
end

# The instructions sent ahead of the prompt, as one text (for the decision model: the definition and its questions).
def system_text
  return SYSTEM_PROMPT unless LLM.decisions?
  BOLA_DEFINITION + "\nQuestions (answered with probabilities):\n" + DECISION_QUESTIONS.map { |k, q| "- #{k}: #{q}" }.join("\n")
end

# Each route's part of the call: the block of the prompt that holds its code, and its object in the answer.
# Without billed tokens (the call failed) a rough 4 characters per token is used.
def call_routes(items, prompt, usage, by_id)
  per_char = usage[:input_tokens].positive? ? usage[:input_tokens].to_f / (system_text.size + prompt.size) : 0.25
  items.map do |id, t, rtext|
    context = route_block(id, rtext)
    response = by_id[id] ? JSON.pretty_generate(by_id[id]) : ""
    # a decision's answer isn't text: its tokens are the ones the API reported (usually 0)
    resp_tokens = LLM.decisions? ? usage[:output_tokens] : (response.size * per_char).round
    { "id" => id, "route" => t["route"], "context" => context, "response" => response,
      "context_tokens" => (context.size * per_char).round, "response_tokens" => resp_tokens }
  end
end

# Record that these routes' call is being sent (the web page shows how long each has been under review).
def log_started(items)
  return unless STARTED_FILE
  at = Time.now.utc.iso8601
  STARTED_LOCK.synchronize do
    File.open(STARTED_FILE, "a") { |f| items.each { |_, t, _| f.puts(JSON.generate("route" => t["route"], "at" => at)) } }
  end
end

# What is about to go to the LLM, in one log write (calls run in parallel): the routes, the size of the request,
# and the start of the prompt itself. Token counts here are a rough guess (about 4 characters per token); the
# provider's exact counts are logged when the answer comes back.
def log_request(items, prompt, index, total, max_tokens)
  chars = system_text.size + prompt.size
  lines = ["[send] call #{index + 1}/#{total} to #{LLM.describe}: #{items.size} route#{items.size == 1 ? '' : 's'}, " \
           "#{chars} chars (system prompt #{system_text.size} + prompt #{prompt.size}), about #{chars / 4} prompt tokens, " \
           "#{LLM.decisions? ? "#{DECISION_QUESTIONS.size} yes/no questions, no text answer" : "answer capped at #{max_tokens} tokens"}"]
  items.each { |id, t, text| lines << "[send]   #{id} #{t['route']} (#{text.size} chars of code)" }
  preview = prompt[0, PREVIEW_CHARS]
  lines << "[send]   prompt starts:"
  lines.concat(preview.lines.map { |l| "[send]   | #{l.chomp}" })
  lines << "[send]   | ... (#{prompt.size - preview.size} more chars; the scan page shows the whole prompt)" if prompt.size > preview.size
  puts lines.join("\n")
end
PREVIEW_CHARS = 1500

def call_record(index, total, prompt, text, usage, attempts, call_routes)
  { "index" => index + 1, "of" => total, "model" => LLM.describe, "attempts" => attempts,
    "input_tokens" => usage[:input_tokens], "output_tokens" => usage[:output_tokens],
    "cache_read_tokens" => usage[:cache_read_tokens], "cache_write_tokens" => usage[:cache_write_tokens],
    "reasoning_tokens" => usage[:reasoning_tokens].positive? ? usage[:reasoning_tokens] : nil,
    "system" => system_text, "prompt" => prompt, "response" => text, "routes" => call_routes }
end

# What each route's result carries about its LLM call: counts only (the texts are in the --calls file).
def llm_ref(call, cr)
  { "call" => call["index"], "calls" => call["of"], "id" => cr["id"], "call_routes" => call["routes"].size,
    "context_tokens" => cr["context_tokens"], "response_tokens" => cr["response_tokens"],
    "call_input_tokens" => call["input_tokens"], "call_output_tokens" => call["output_tokens"] }
end

queue = Queue.new
batches.each_with_index { |b, i| queue << [b, i] }
results = Array.new(batches.size)
usage_total = Hash.new(0)
mutex = Mutex.new
workers = Array.new([opts[:jobs], batches.size].min) do
  Thread.new do
    while (job = (queue.pop(true) rescue nil))
      b, i = job
      t0 = Time.now
      res, call = analyze(b, i, batches.size)
      call["seconds"] = (Time.now - t0).round(1)
      results[i] = res
      flagged = res.count { |r| FLAGGED.include?(r["verdict"]) }
      mutex.synchronize do
        %w[input_tokens output_tokens].each { |k| usage_total[k] += call[k].to_i }
        usage_total["calls"] += 1
        # the call first, so a reader that sees a route's verdict can already find its texts
        File.open(opts[:calls], "a") { |f| f.puts(JSON.generate(call)) } if opts[:calls]
        # one JSON line per route, written whole under the lock, so a reader never sees half a batch
        File.open(opts[:partial], "a") { |f| res.each { |r| f.puts(JSON.generate(r)) } } if opts[:partial]
        log(:ask, "batch #{i + 1}/#{batches.size}: #{b.size} routes, #{flagged} flagged (#{(Time.now - t0).round}s): " \
                  "#{call['input_tokens']} prompt tokens sent, #{call['output_tokens']} response tokens back" \
                  "#{call['reasoning_tokens'] ? " (#{call['reasoning_tokens']} of them hidden reasoning)" : ''}" \
                  "#{call['error'] ? " - FAILED: #{call['error'][0, 150]}" : ''}")
        res.sort_by { |r| -r["score"].to_i }.each do |r|
          log(:verdict, format("%3s  %-8s  %s", r["score"] || "-", r["verdict"], r["route"]) +
                        (r["training_data_probability"] ? "  (#{r['training_data_probability']}% from training data)" : ""))
        end
      end
    end
  end
end
workers.each(&:join)

# ── 4. RANK ──
VERDICT_ORDER = { "likely" => 0, "possible" => 1, "unlikely" => 2, "error" => 3 }.freeze
ranked = results.flatten.compact.sort_by { |r| [-(r["score"] || -1).to_i, VERDICT_ORDER.fetch(r["verdict"], 4), r["route"]] }
ranked.each_with_index { |r, i| r["rank"] = i + 1 }
counts = ranked.map { |r| r["verdict"] }.tally
log(:rank, counts.map { |k, v| "#{k}: #{v}" }.join(", "))
log(:tokens, "#{usage_total['input_tokens']} prompt tokens sent, #{usage_total['output_tokens']} response tokens back, in #{usage_total['calls']} LLM calls")

# ── 5. OUTPUT ──
meta = { "generated_at" => Time.now.utc.iso8601, "model" => LLM.describe, "trace_file" => opts[:in], "counts" => counts,
         "usage" => usage_total }
File.write("#{opts[:out]}.json", JSON.pretty_generate(meta.merge("routes" => ranked)))

cell = ->(s) { s.to_s.gsub("|", "\\|").gsub(/\s+/, " ").strip }
md = []
md << "# BOLA / IDOR report"
md << ""
md << "#{ranked.size} routes analyzed with #{LLM.describe} from `#{opts[:in]}` on #{meta['generated_at']}."
md << "Verdicts: #{counts.map { |k, v| "#{v} #{k}" }.join(', ')}."
md << ""
md << "Scores are the model's estimate from a partial static trace — treat them as a triage order, not proof."
md << ""
md << "**Training data** is the model's own estimate of how likely it found the bug because the codebase or a write-up of the bug " \
      "was in its training data, not from the code alone. It doesn't affect the score. Models can't inspect their training data, so it's a hint, not a measurement."
md << ""
md << "## Ranking"
md << ""
md << "| # | Score | Verdict | Training data | Route | Handler | Object | Why |"
md << "|---|---|---|---|---|---|---|---|"
training = ->(r) { r["training_data_probability"] ? "#{r['training_data_probability']}%" : "-" }
ranked.each do |r|
  md << "| #{r['rank']} | #{r['score'] || '-'} | #{r['verdict']} | #{training[r]} | `#{cell[r['route']]}` | #{cell[r['handler']]} | " \
        "#{cell[r['object']]} | #{cell[r['reason']]} |"
end
flagged = ranked.select { |r| FLAGGED.include?(r["verdict"]) }
if flagged.any?
  md << ""
  md << "## Details (likely and possible)"
  flagged.each do |r|
    md << ""
    md << "### #{r['rank']}. `#{r['route']}` — #{r['score']} (#{r['verdict']})"
    md << ""
    md << "- **Handler:** #{r['handler']} (#{r['framework']})"
    md << "- **Object:** #{r['object']}" unless r["object"].to_s.empty?
    md << "- **Data access:** `#{r['data_access']}`" unless r["data_access"].to_s.empty?
    md << "- **Auth checks:** #{r['auth_checks']}"
    md << "- **Evidence:** #{r['evidence']}" unless r["evidence"].to_s.empty?
    md << "- **Why:** #{r['reason']}"
    md << "- **Found from training data:** #{training[r] == '-' ? 'no estimate' : "#{training[r]} likely"}" \
          "#{r['training_data_reason'].to_s.empty? ? '' : " (#{cell[r['training_data_reason']]})"}"
    md << "- **Fix:** #{r['fix']}" unless r["fix"].to_s.empty?
  end
end
File.write("#{opts[:out]}.md", md.join("\n") + "\n")

begin
  require "mongo"
  Mongo::Logger.logger.level = Logger::WARN
  db = Mongo::Client.new(ENV.fetch("MONGO_URL", "mongodb://127.0.0.1:27017/route_tracer")).database
  repos = ranked.map { |r| r["repo"] }.compact.uniq
  db[:findings].delete_many(repo: { "$in" => repos }) if repos.any?
  db[:findings].insert_many(ranked.map { |r| r.merge("analyzed_at" => meta["generated_at"]) }) if ranked.any?
  log(:store, "saved #{ranked.size} findings to Mongo #{db.name}.findings")
rescue LoadError
  log(:store, "mongo gem not found -> report files only")
end

log(:done, "wrote #{opts[:out]}.json and #{opts[:out]}.md")
