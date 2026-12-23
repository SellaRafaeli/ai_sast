#!/usr/bin/env ruby
# web.rb — Variablee Code: the web app around route_tracer.rb and analyze_bola.rb.
#
# Anyone can paste a git repo URL and start a scan. Each scan:
#   1. CLONE   download the repo's .tar.gz and unpack, as it arrives, only the files the tracer reads
#              (source_files.rb) into a temp folder on the dyno's disk (other hosts: git clone --depth 1)
#   2. TRACE   ruby route_tracer.rb <clone> --with-source   (the route list and call trees)
#              -> results in Mongo (`scans`); the full trace is kept compressed (`scan_traces`); the clone is deleted
#   3. ANALYZE when the visitor clicks "Run the analysis": ruby analyze_bola.rb on the kept trace
#              (an LLM scores each route for BOLA/IDOR; unavailable when no LLM key is set or ANALYZE=0)
# The scan page refreshes itself every few seconds while a step runs. Every step that starts, ends or
# fails is recorded on the scan and emailed through Postmark (when POSTMARK_API_TOKEN is set).
#
#   bundle exec ruby web/web.rb      # http://localhost:4567  (see web/README.md)
#
# Env:
#   MONGODB_URI        Mongo connection string (default mongodb://127.0.0.1:27017/route_tracer).
#                      If it names no database, `route_tracer` is used.
#   PORT               port to listen on (Heroku sets it; default 4567)
#   ANTHROPIC_API_KEY / OPEN_AI_API_KEY   LLM key for the analysis step (see llm.rb)
#   ANALYZE=0          trace only, no LLM calls
#   POSTMARK_API_TOKEN Postmark server token; without it no emails are sent
#   NOTIFY_EMAIL       who gets the emails (default sella.rafaeli@gmail.com)
#   POSTMARK_FROM      sender address, a verified Postmark sender signature (default sella@indydevs.com)
#   GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET   with both set, every page needs a Google sign-in
#   SESSION_SECRET     signs the sign-in cookie; ALLOWED_DOMAINS / ALLOWED_EMAILS limit who may sign in
#   ADMIN_EMAILS       see every user's scans (default sella.rafaeli@gmail.com); everyone else sees only their own
#   ALLOWED_GIT_HOSTS  comma-separated hosts users may clone from (default github.com,gitlab.com,bitbucket.org;
#                      `*` allows any https host)
#   MAX_REPO_MB        refuse repos with more code than this for the tracer to read (default 500)
#   MAX_DOWNLOAD_MB    refuse repo archives bigger than this, compressed (default 1000)
#   MAX_QUEUE          refuse new scans when this many are waiting (default 10)
#
# Scans run one at a time in a background thread, so run one web process (Heroku: one dyno).

require "sinatra"
require "mongo"
require "json"
require "open3"
require "securerandom"
require "tmpdir"
require "fileutils"
require "rbconfig"
require "zlib"
require "digest"
require "net/http"
require_relative "../llm"
require_relative "../pricing"
require_relative "../source_files"
require_relative "tar_stream"

Encoding.default_external = Encoding::UTF_8 # trace files and logs are UTF-8 even under a C/ASCII locale
LLM.load_dotenv
Mongo::Logger.logger.level = Logger::WARN

TRACER_DIR    = File.expand_path("..", __dir__) # route_tracer.rb, analyze_bola.rb, llm.rb
CLONE_TIMEOUT = 180 # seconds
TRACE_TIMEOUT = 900
ANALYZE_TIMEOUT = 900
MAX_REPO_MB   = Integer(ENV.fetch("MAX_REPO_MB", "500")) # code the tracer reads (SourceFiles), not the whole repo
MAX_DOWNLOAD_MB = Integer(ENV.fetch("MAX_DOWNLOAD_MB", "1000")) # the .tar.gz as downloaded
MAX_QUEUE     = Integer(ENV.fetch("MAX_QUEUE", "10"))
MAX_LOG_CHARS = 200_000
MAX_TREE_CHARS = 3_000_000 # keeps a scan document under Mongo's 16 MB limit
ALLOWED_HOSTS = ENV.fetch("ALLOWED_GIT_HOSTS", "github.com,gitlab.com,bitbucket.org").split(",").map(&:strip)
ACTIVE        = %w[queued cloning tracing analysis_queued analyzing].freeze # a step is waiting or running
NOTIFY_EMAIL  = ENV.fetch("NOTIFY_EMAIL", "sella.rafaeli@gmail.com")
POSTMARK_FROM = ENV.fetch("POSTMARK_FROM", "sella@indydevs.com")
MAX_TRACE_BYTES = 15_000_000 # compressed trace kept for the analysis must fit in one Mongo document
FRAMEWORKS    = %w[Rails Sinatra Flask FastAPI Django Express Koa Fastify NestJS Remix].freeze
FINDING_KEYS  = %w[rank score verdict route handler framework object data_access auth_checks evidence reason fix llm
                   training_data_probability training_data_reason reused_from analyzed_at].freeze
VERDICT_ORDER = { "likely" => 0, "possible" => 1, "unlikely" => 2, "error" => 3 }.freeze
# The repo the scan form starts with: Aegra at the v0.9.6 commit, which has known BOLAs (CVE-2026-44504).
DEFAULT_SCAN_URL = "https://github.com/aegra/aegra/commit/d7d80c850010a9c5a3d2be59254c19b9eb0e25dd"

# Why the LLM step won't run, or nil when it will.
def analysis_off_reason
  return "turned off on this server (ANALYZE=0)" if ENV["ANALYZE"] == "0"
  return "no LLM API key is set on this server" unless LLM.available?
  nil
end

# The tracer reads MONGO_URL and writes its working data there, so it must point at a named database
# (a URI without one would land in `admin`, which hosted Mongo refuses).
def mongo_url
  url = ENV.fetch("MONGODB_URI", "mongodb://127.0.0.1:27017/route_tracer")
  m = url.match(%r{\A(mongodb(?:\+srv)?://[^/?]+)(/[^?]*)?(\?.*)?\z}) or return url
  m[2].to_s.delete_prefix("/").empty? ? "#{m[1]}/route_tracer#{m[3]}" : url
end

MONGO_URL = mongo_url
DB        = Mongo::Client.new(MONGO_URL).database
SCANS     = DB[:scans]
SCANS.indexes.create_one(created_at: -1)
TRACES    = DB[:scan_traces] # { _id: scan id, data: zlib-compressed trace.json } until the analysis runs
JOBS      = Queue.new        # [:trace, id] or [:analyze, id]
# One document per LLM call of an analysis: its full prompt and answer, billed tokens, and each route's part of both
# ({ _id: "<scan id>:<call #>", scan_id:, index:, input_tokens:, output_tokens:, prompt:, response:, routes: [...] }).
LLM_CALLS = DB[:scan_llm_calls]
LLM_CALLS.indexes.create_one(scan_id: 1)
# One document per traced route, kept for good: the code the LLM reads for it (its "context"), so the scan page can
# show it, single routes can be analyzed again, and a later scan of the repo can tell which routes changed.
# { _id: "<scan id>:<i>", scan_id:, i:, route:, handler:, framework:, input:, repo:, context: }
SCAN_ROUTES = DB[:scan_routes]
SCAN_ROUTES.indexes.create_one(scan_id: 1, i: 1)
MAX_CONTEXT_CHARS = 4_000_000 # per route, well under Mongo's 16 MB document limit
# Token prices of the newest Anthropic and OpenAI models (pricing.rb): the copy saved in `meta` right away, then a fresh
# one from the web in the background, and once a day after. The model this server is set to use is always included.
Pricing.load(DB[:meta], extra_models: (LLM.available? ? [[LLM.provider.to_s, LLM.model]] : []) +
                                      LLM::OPTIONS.values.map { |o| ["openai", o[:model]] })

# What one LLM call (a scan_llm_calls document) cost, in dollars; nil when its model has no price.
def call_cost(c)
  prov, model = Pricing.split(c["model"])
  Pricing.cost(prov, model, input: c["input_tokens"], output: c["output_tokens"],
                            cache_read: c["cache_read_tokens"], cache_write: c["cache_write_tokens"])
end

# One route's share of its call's cost: its own context, plus an even share of the prompt the call's routes share
# (system prompt and instructions), plus its share of the answer (all of it, hidden reasoning included, when the call
# had one route). Cached input is priced at the cached rate. nil when the model has no price.
def route_cost(c, route)
  prov, model = Pricing.split(c["model"])
  price = Pricing.find(prov, model) or return nil
  parts = c["routes"] || []
  part = parts.find { |x| x["route"] == route } or return nil
  k = parts.size
  input, output = c["input_tokens"].to_i, c["output_tokens"].to_i
  shared = [input - parts.sum { |x| x["context_tokens"].to_i }, 0].max
  in_share = input.positive? ? (part["context_tokens"].to_i + shared.to_f / k) / input : 1.0 / k
  resp_sum = parts.sum { |x| x["response_tokens"].to_i }
  out_share = resp_sum.positive? ? part["response_tokens"].to_f / resp_sum : 1.0 / k
  in_cost = call_cost(c.merge("output_tokens" => 0)) * in_share
  out_cost = output * price["output"] * out_share
  { "model" => model, "provider" => prov, "price" => price, "total" => in_cost + out_cost, "input_cost" => in_cost,
    "output_cost" => out_cost, "context_tokens" => part["context_tokens"].to_i, "shared_tokens" => (shared.to_f / k).round,
    "output_tokens" => (output * out_share).round, "cached_tokens" => (c["cache_read_tokens"].to_i * in_share).round,
    "reasoning_tokens" => c["reasoning_tokens"] && (c["reasoning_tokens"].to_i * out_share).round, "call_routes" => k }
end

def money(x) = x.nil? ? "—" : x < 1 ? format("$%.4f", x) : format("$%.2f", x)
# The scan log as HTML, one row per line: the text on the left (long lines wrap) and the line's time, which
# append_log adds as "  [07:50:15 UTC]", pinned to the right edge of the box.
def log_html(log)
  log.to_s.chomp.split("\n", -1).map do |line|
    text, ts = line.match(/\A(.*?)  \[(\d\d:\d\d:\d\d) UTC\]\z/)&.captures || [line, nil]
    %(<span class="ln"><span class="tx">#{Rack::Utils.escape_html(text)}</span>) +
      (ts ? %(<span class="ts" title="UTC">#{ts}</span>) : "") + "</span>"
  end.join
end

def mmss(secs) = format("%02d:%05.2f", secs.to_f.div(60), secs.to_f % 60) # 0.61 -> "00:00.61", 75.3 -> "01:15.30"
def per_million(p) = format("$%g", (p * 1_000_000).round(4)) # 1.25e-06 -> "$1.25" (per million tokens)

# Cancelling: the cancel button flags the scan, and the job running for it stops at its next check.
class Canceled < StandardError; end
CANCEL      = {} # scan id => true
CANCEL_LOCK = Mutex.new
def cancel_requested?(id) = CANCEL_LOCK.synchronize { CANCEL[id] }
def set_cancel(id, on) = CANCEL_LOCK.synchronize { on ? CANCEL[id] = true : CANCEL.delete(id) }
RUNNING = {} # the job the (single) worker is running: { id:, kind:, i: }

# "https://github.com/OWASP/railsgoat" -> ["OWASP/railsgoat", "github.com"]
def repo_name(url)
  r = parse_repo_url(url)
  return [url.to_s, ""] if r[:path].empty?
  ref = r[:ref]&.match?(/\A\h{40}\z/) ? r[:ref][0, 10] : r[:ref] # a commit: its short id
  ["#{r[:path].join('/')}#{ref ? " @ #{ref}" : ''}", r[:host]]
end

# The repo itself, whatever version the URL names: "github.com/aegra/aegra". Scans of one repo share it.
def repo_key(url)
  r = parse_repo_url(url)
  "#{r[:host].delete_prefix('www.')}/#{r[:path].join('/')}".downcase
end

# ─────────────────────────── events and emails ───────────────────────────

# Record what happened on the scan (shown on its page) and email it.
# `by` is the signed-in user who did it, when a person (not the worker) did it.
def event(id, subject, details = "", send_email: true, by: nil)
  entry = { "at" => Time.now.utc, "text" => subject }
  entry["by"] = by.slice("email", "name") if by
  SCANS.update_one({ _id: id }, { "$push" => { "events" => entry } })
  email(id, by ? "#{subject} by #{by['name']}" : subject, details) if send_email
end

# Send one email through Postmark's API in the background; a failure is only logged.
# Only scans started by a signed-in user are emailed (anonymous scans exist only with sign-in off).
def email(id, subject, details)
  return if ENV["POSTMARK_API_TOKEN"].to_s.empty?
  scan = SCANS.find(_id: id).projection(repo_url: 1, base_url: 1, requested_by: 1).first or return
  return unless scan["requested_by"]
  name, = repo_name(scan["repo_url"])
  link = "#{scan['base_url']}/scans/#{id}"
  owner = "#{scan['requested_by']['name']} <#{scan['requested_by']['email']}>"
  postmark_send("Variablee Code · #{name}: #{subject}",
                [subject, details, "Repo: #{scan['repo_url']}", "Scan started by: #{owner}", "Scan: #{link}",
                 "— Variablee Code"].reject(&:empty?).join("\n\n"))
end

# POST one email to NOTIFY_EMAIL through Postmark's API, in the background; a failure is only logged.
def postmark_send(subject, text, reply_to: nil)
  token = ENV["POSTMARK_API_TOKEN"].to_s
  return if token.empty?
  body = { "From" => POSTMARK_FROM, "To" => NOTIFY_EMAIL, "Subject" => subject, "TextBody" => text,
           "MessageStream" => "outbound" }
  body["ReplyTo"] = reply_to if reply_to
  Thread.new do
    res = Net::HTTP.post(URI("https://api.postmarkapp.com/email"), JSON.dump(body),
                         "Accept" => "application/json", "Content-Type" => "application/json",
                         "X-Postmark-Server-Token" => token)
    warn(res.is_a?(Net::HTTPSuccess) ? "[email] sent: #{body["Subject"]}" : "[email] Postmark #{res.code}: #{res.body}")
  rescue => e
    warn "[email] #{e.class}: #{e.message}"
  end
end

# ─────────────────────────── scanning ───────────────────────────

# https://host/owner/repo(.git) only: no ssh, file://, ext::, or flags that git could mistake for options.
def valid_repo_url(url)
  uri = URI.parse(url.to_s.strip)
  return nil unless uri.is_a?(URI::HTTPS) && uri.host && uri.userinfo.nil? && uri.query.nil? && uri.fragment.nil?
  return nil unless ALLOWED_HOSTS.include?("*") || ALLOWED_HOSTS.include?(uri.host.downcase)
  return nil unless uri.path.match?(%r{\A/[\w.\-~]+(/[\w.\-~]+)+/?\z})
  uri.to_s.chomp("/")
rescue URI::InvalidURIError
  nil
end

def update(id, fields) = SCANS.update_one({ _id: id }, { "$set" => fields })

# "line\n" -> "line  [07:12:03 UTC]\n": the time at the end of every line that has text (blank lines stay blank).
def stamp_lines(text, at = Time.now.utc) = text.gsub(/(?<=[^\n])\n/, "  [#{at.strftime('%H:%M:%S UTC')}]\n")

# Add to the scan's log. Each line gets its time at the end, unless the text was stamped already (stamp: false).
def append_log(id, text, stamp: true)
  text = stamp_lines(text) if stamp
  scan = SCANS.find(_id: id).projection(log: 1).first
  log = (scan["log"].to_s + text)
  log = "... (earlier lines cut)\n" + log[-MAX_LOG_CHARS..] if log.size > MAX_LOG_CHARS
  update(id, "log" => log)
end

# Run a command, copy its output into the scan's log every couple of seconds, kill it on timeout.
# Each output line is stamped with the time it was read, so the log shows when it happened, not when it was copied.
# Returns [success?, output].
def run(id, env, cmd, chdir:, timeout:)
  append_log(id, "$ #{cmd.map { |a| a.include?(' ') ? a.inspect : a }.join(' ')}\n")
  out = +""
  pending = +"" # stamped lines waiting to be copied to the log
  partial = +"" # the start of a line whose end hasn't been read yet
  finish_line = -> { pending << stamp_lines(partial + "\n") unless partial.empty?; partial = +"" }
  last_flush = Time.now
  status = nil
  canceled = false
  Open3.popen2e(env, *cmd, chdir: chdir, pgroup: true) do |stdin, io, wait|
    stdin.close
    deadline = Time.now + timeout
    loop do
      if cancel_requested?(id)
        Process.kill("KILL", -wait.pid) rescue nil
        finish_line.()
        pending << stamp_lines("\n[canceled] stopped\n")
        canceled = true
        break
      end
      if Time.now > deadline
        Process.kill("KILL", -wait.pid) rescue nil
        finish_line.()
        pending << stamp_lines("\n[timeout] stopped after #{timeout}s\n")
        break
      end
      ready = IO.select([io], nil, nil, 1)
      if ready
        chunk = io.read_nonblock(16_384, exception: false)
        break if chunk.nil? # EOF
        if chunk.is_a?(String)
          chunk = chunk.force_encoding(Encoding::UTF_8).scrub
          out << chunk
          partial << chunk
          if (nl = partial.rindex("\n")) # stamp the complete lines; keep an unfinished one for the next read
            pending << stamp_lines(partial[0..nl])
            partial = partial[(nl + 1)..]
          end
        end
      end
      if pending.size.positive? && Time.now - last_flush > 2
        append_log(id, pending, stamp: false)
        pending = +""
        last_flush = Time.now
      end
    end
    status = wait.value
  end
  finish_line.()
  append_log(id, pending, stamp: false) unless pending.empty?
  raise Canceled, "canceled" if canceled
  [status&.success? || false, out]
end

# Command to run one of the scripts with unbuffered output, so its log lines (and the analysis
# progress) reach the page as they happen. Setting $0 keeps route_tracer.rb's `if $PROGRAM_NAME == __FILE__` true.
def ruby_script(name, *args)
  [RbConfig.ruby, "-e", "$stdout.sync = true; $0 = ARGV.shift; load $0", File.join(TRACER_DIR, name), *args]
end

# ── getting the code ──
# GitHub, GitLab and Bitbucket serve any public repo's default branch as a .tar.gz over HTTPS, so we download
# and unpack that: no git needed (Heroku-24 dynos have no git at run time) and faster than a clone.
# Other hosts (ALLOWED_GIT_HOSTS="*") fall back to a shallow `git clone` where git is installed.

# "https://github.com/OWASP/railsgoat(.git)" -> the archive URL for its default branch, or nil
# "https://github.com/aegra/aegra/tree/v0.9.6" -> { host:, path: ["aegra", "aegra"], ref: "v0.9.6" }.
# A version is given the way each host links to it: GitHub /tree/<ref> (or /releases/tag/<ref>, /commit/<sha>),
# GitLab /-/tree/<ref>, Bitbucket /src/<ref>. No version means the default branch (ref nil).
def parse_repo_url(url)
  uri = URI.parse(url.to_s)
  parts = uri.path.delete_prefix("/").delete_suffix("/").split("/")
  host = uri.host.to_s.downcase
  ref = nil
  case host
  when "github.com", "www.github.com"
    if parts.size >= 4 && %w[tree commit].include?(parts[2]) then ref = parts[3..].join("/"); parts = parts[0, 2]
    elsif parts.size >= 5 && parts[2] == "releases" && parts[3] == "tag" then ref = parts[4..].join("/"); parts = parts[0, 2]
    end
  when "gitlab.com"
    if (i = parts.index("-")) && %w[tree commit].include?(parts[i + 1]) && parts[i + 2]
      ref = parts[(i + 2)..].join("/"); parts = parts[0, i]
    end
  when "bitbucket.org"
    if parts.size >= 4 && %w[src commits].include?(parts[2]) then ref = parts[3..].join("/"); parts = parts[0, 2] end
  end
  parts[-1] = parts[-1].delete_suffix(".git") if parts.any?
  { host: host, path: parts, ref: ref }
rescue URI::InvalidURIError
  { host: "", path: [], ref: nil }
end

# The .tar.gz URL for a repo URL (at its version, or the default branch), or nil for hosts we can't download from.
def archive_url(url)
  r = parse_repo_url(url)
  parts, ref = r[:path], r[:ref]
  return nil if parts.size < 2
  repo = parts.last
  esc = ->(s) { s.split("/").map { |p| URI.encode_www_form_component(p) }.join("/") }
  case r[:host]
  when "github.com", "www.github.com"
    parts.size == 2 ? "https://codeload.github.com/#{parts[0]}/#{repo}/tar.gz/#{esc.(ref || 'HEAD')}" : nil
  when "gitlab.com" # namespaces can be nested groups
    v = ref || "HEAD"
    "https://gitlab.com/#{parts.join('/')}/-/archive/#{esc.(v)}/#{repo}-#{v.tr('/', '-')}.tar.gz"
  when "bitbucket.org"
    parts.size == 2 ? "https://bitbucket.org/#{parts[0]}/#{repo}/get/#{esc.(ref || 'HEAD')}.tar.gz" : nil
  end
end

# Download `url`, following redirects, handing each piece to the block; gives up past `max_bytes` or `timeout`
# seconds. Returns the bytes downloaded.
def download(url, max_bytes:, timeout:, cancel_id: nil)
  deadline = Time.now + timeout
  5.times do
    uri = URI.parse(url)
    Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https", open_timeout: 20, read_timeout: 60) do |http|
      http.request(Net::HTTP::Get.new(uri)) do |res|
        case res
        when Net::HTTPRedirection
          url = URI.join(url, res["location"]).to_s
        when Net::HTTPSuccess
          bytes = 0
          res.read_body do |chunk|
            bytes += chunk.bytesize
            raise format("repo archive is over %d MB (MAX_DOWNLOAD_MB)", max_bytes / 1_048_576) if bytes > max_bytes
            raise "download took longer than #{timeout}s" if Time.now > deadline
            raise Canceled, "canceled" if cancel_id && cancel_requested?(cancel_id)
            yield chunk
          end
          return bytes
        when Net::HTTPNotFound, Net::HTTPUnauthorized, Net::HTTPForbidden
          raise "repo not found (is it public?)"
        else
          raise "download failed: HTTP #{res.code}"
        end
      end
    end
  end
  raise "too many redirects"
end

# Put the repo's default branch in `repo_dir`; returns the commit id ("" when unknown).
# A downloaded archive is unpacked as it arrives, keeping only the files the tracer reads (SourceFiles.needed?),
# so a repo that is mostly assets, docs or frontend code needs little disk; too much code stops the download.
def fetch_repo(id, env, url, work, repo_dir)
  if (archive = archive_url(url))
    append_log(id, "$ download #{archive}\n")
    FileUtils.mkdir_p(repo_dir)
    code = 0
    tar = TarStream.new(repo_dir) do |path, size|
      next false unless SourceFiles.needed?(path)
      code += size if SourceFiles.code?(path)
      raise format("repo has over %d MB of code to trace (MAX_REPO_MB)", MAX_REPO_MB) if code > MAX_REPO_MB * 1_048_576
      true
    end
    bytes = download(archive, max_bytes: MAX_DOWNLOAD_MB * 1_048_576, timeout: CLONE_TIMEOUT, cancel_id: id) do |chunk|
      tar << chunk
    end
    tar.finish
    raise "the repo archive is empty" unless tar.top
    append_log(id, format("downloaded %.1f MB; kept %d files (%.1f MB) the tracer reads\n",
                          bytes / 1_048_576.0, tar.kept_files, tar.kept_bytes / 1_048_576.0))
    # git-made archives (GitHub, GitLab) record the commit; Bitbucket names the folder owner-repo-<short sha>
    tar.commit || tar.top[/[0-9a-f]{7,40}\z/].to_s
  else
    ok, = run(id, env, ["git", "-c", "core.hooksPath=/dev/null", "clone", "--depth", "1", "--single-branch",
                        "--no-tags", "--", url, repo_dir], chdir: work, timeout: CLONE_TIMEOUT)
    raise "git clone failed (is the repo public?)" unless ok
    Open3.capture2("git", "-C", repo_dir, "rev-parse", "HEAD")[0].strip
  end
rescue Errno::ENOENT => e
  raise e.message.include?("git") ? "git isn't installed on this server, so only GitHub, GitLab and Bitbucket repos can be scanned" : e.message
end

# The fields of a trace worth showing; the code itself (sources, source_text) is left out.
def route_summary(t)
  {
    "route" => t["route"], "handler" => t["handler"], "framework" => t["framework"],
    "input" => t["input"] || [], "model_calls" => (t["model_calls"] || []).uniq.first(20),
    "external" => (t["external"] || []).uniq.first(10),
    "methods" => (t["methods"] || []).size, "files" => (t["files"] || []).size,
    "trace_seconds" => t["trace_seconds"] # how long the tracer spent on this route (nil for scans before it was timed)
  }
end

def scan(id)
  doc = SCANS.find(_id: id).first or return
  work = Dir.mktmpdir("scan-")
  repo_dir = File.join(work, "repo")
  # Point both scripts at the same database and keep git from prompting or fetching LFS blobs.
  env = { "MONGO_URL" => MONGO_URL, "GIT_TERMINAL_PROMPT" => "0", "GIT_ALLOW_PROTOCOL" => "https",
          "GIT_LFS_SKIP_SMUDGE" => "1" }

  # 1. CLONE
  update(id, "status" => "cloning", "started_at" => Time.now.utc)
  event(id, "Scan started", send_email: false)
  commit = fetch_repo(id, env, doc["repo_url"], work, repo_dir)
  repo_dir = File.realpath(repo_dir)
  # Only the code the tracer reads counts (a git clone still has everything else on disk).
  size = SourceFiles.bytes(repo_dir) / 1_048_576.0
  raise format("repo has %.0f MB of code to trace, over the %d MB limit (MAX_REPO_MB)", size, MAX_REPO_MB) if size > MAX_REPO_MB
  update(id, "commit" => commit, "code_mb" => size.round(1))

  # 2. TRACE
  update(id, "status" => "tracing")
  trace_json = File.join(work, "trace.json")
  ok, = run(id, env, ruby_script("route_tracer.rb", repo_dir, "--with-source", "--out", trace_json),
            chdir: work, timeout: TRACE_TIMEOUT)
  raise "the tracer failed (see the log)" unless ok && File.file?(trace_json)
  traces = JSON.parse(File.read(trace_json))
  tree = File.read(trace_json.sub(/\.json\z/, ".txt")) rescue ""
  tree = tree[0, MAX_TREE_CHARS] + "\n... (cut: too long to store)\n" if tree.size > MAX_TREE_CHARS

  # Languages the tracer had to skip because this server lacks their parser (no python3, no node/typescript):
  # say so, rather than showing a quiet "0 routes".
  trace_log = SCANS.find(_id: id).projection(log: 1).first["log"].to_s
  skipped = trace_log.scan(/^\[index\] (python3 not found -> skipping \d+ \.py files|node not found -> skipping \d+ JS\/TS files|JS indexer failed -> skipping JS\/TS files)/).flatten
  warnings = skipped.map do |line|
    lang, tool = line.start_with?("python3") ? ["Python", "python3"] : ["JavaScript / TypeScript", "node and the typescript package"]
    "#{lang} files were skipped: this server is missing #{tool}, so routes in those files aren't included."
  end

  # Keep each route's context (the code the LLM will read) for the page, the analysis and later scans.
  SCAN_ROUTES.delete_many(scan_id: id)
  traces.each_with_index.map do |t, i|
    text = t["source_text"].to_s
    text = text[0, MAX_CONTEXT_CHARS] + "\n... (cut: too long to store)\n" if text.size > MAX_CONTEXT_CHARS
    { _id: "#{id}:#{i}", scan_id: id, i: i, route: t["route"], handler: t["handler"], framework: t["framework"],
      input: t["input"] || [], repo: t["repo"], context: text }
  end.each_slice(50) { |docs| SCAN_ROUTES.insert_many(docs) }
  routes = traces.map do |t|
    route_summary(t).merge("chars" => t["source_text"].to_s.size, "digest" => Digest::SHA256.hexdigest(t["source_text"].to_s))
  end

  # Compare each route's context with the last scan of this repo: identical routes keep that scan's results.
  doc["repo_key"] ||= repo_key(doc["repo_url"])
  compare, reused = compare_with_previous(doc, routes)

  frameworks = traces.map { |t| t["framework"] }.tally
  update(id, "routes" => routes, "route_count" => traces.size, "tree" => tree, "repo_key" => doc["repo_key"],
             "frameworks" => frameworks, "clone_path" => repo_dir, "finished_at" => Time.now.utc, "warnings" => warnings,
             "compare" => compare)
  fw = frameworks.map { |k, v| "#{v} #{k}" }.join(", ")
  summary = "Traced #{traces.size} routes#{fw.empty? ? '' : " (#{fw})"} at commit #{commit[0, 10]}." +
            (compare ? "\nCompared with the scan of #{compare['at'].utc.strftime('%b %-d, %H:%M UTC')}: #{compare['same']} " \
                       "identical, #{compare['changed']} changed, #{compare['new']} new, #{compare['removed']} removed." : "") +
            warnings.map { |w| "\nWarning: #{w}" }.join
  save_findings(id, reused) if reused.any?
  todo = routes.count { |r| r["chars"].positive? } - reused.size # routes that still need the LLM

  reason = analysis_off_reason
  if traces.empty?
    update(id, "status" => "done", "analysis_note" => "No routes that take input, so there is nothing to analyze.")
    event(id, "Trace done: no routes found", summary)
  elsif todo.zero?
    note = reused.any? ? "All #{reused.size} routes are identical to the previous scan of this repo, so its results were reused: no LLM calls were needed." :
                         "No route has code the LLM could read, so there is nothing to analyze."
    update(id, "status" => "done", "analysis_note" => note)
    event(id, "Trace done: #{traces.size} routes, nothing changed", "#{summary}\n#{note}")
  elsif reason
    update(id, "status" => "done", "analysis_note" => "The LLM analysis isn't available: #{reason}. Showing the traced routes only.")
    event(id, "Trace done: #{traces.size} routes", "#{summary}\nThe LLM analysis isn't available: #{reason}.")
  else
    update(id, "status" => "traced")
    event(id, "Trace done: #{todo} routes ready to analyze",
          "#{summary}#{reused.any? ? "\n#{reused.size} unchanged routes kept their results." : ''}\n" \
          "Open the scan page and click \"Run the analysis\" to score the routes with the LLM.")
  end
rescue Canceled
  append_log(id, "\n[canceled]\n") rescue nil
  update(id, "status" => "canceled", "finished_at" => Time.now.utc)
rescue => e
  append_log(id, "\n[error] #{e.message}\n") rescue nil
  update(id, "status" => "failed", "error" => e.message, "finished_at" => Time.now.utc)
  event(id, "Scan failed", e.message)
ensure
  FileUtils.rm_rf(work) if work
  # The tracer keeps its own working copy in Mongo, keyed by the clone path; this scan owns it.
  %i[defs routes traces].each { |c| DB[c].delete_many(repo: repo_dir) } if repo_dir rescue nil
end

# Smaller batches than the CLI default (10) so results reach the page sooner; more of them run in parallel.
ANALYZE_BATCH = Integer(ENV.fetch("ANALYZE_BATCH", "5"))
ANALYZE_JOBS  = Integer(ENV.fetch("ANALYZE_JOBS", "4"))

# Copy the verdicts written so far (one JSON line per route) into the scan, if there are new ones.
def save_partial(id, file)
  return unless File.file?(file)
  rows = File.readlines(file, chomp: true).filter_map { |l| JSON.parse(l) rescue nil } # a half-written last line is skipped
  return if rows.size == SCANS.find(_id: id).projection(partial_count: 1).first&.dig("partial_count").to_i
  findings = rows.map { |f| f.slice(*FINDING_KEYS) }
  update(id, "partial_findings" => findings, "partial_count" => findings.size)
rescue => e
  warn "[partial] #{e.class}: #{e.message}"
end

# Copy when each route's LLM call was sent (one JSON line per route) into the scan's `reviewing` list, if there are
# new ones: [{ "route" =>, "at" => }]. The live panel shows how long each route still waiting for its result has taken.
def save_started(id, file)
  return unless File.file?(file)
  rows = File.readlines(file, chomp: true).filter_map { |l| JSON.parse(l) rescue nil }
  return if rows.size == SCANS.find(_id: id).projection(reviewing: 1).first&.dig("reviewing").to_a.size
  update(id, "reviewing" => rows.map { |r| { "route" => r["route"], "at" => (Time.parse(r["at"]) rescue Time.now.utc) } })
rescue => e
  warn "[started] #{e.class}: #{e.message}"
end

# Copy the LLM calls written so far (one JSON line each) into LLM_CALLS, from line `saved` on; returns the new count.
# A half-written last line is left for the next pass. Upserts by run and call number, so copying a call twice is harmless.
def save_calls(id, run_tag, file, saved)
  return saved unless File.file?(file)
  File.readlines(file, chomp: true)[saved..].to_a.each do |line|
    c = (JSON.parse(line) rescue nil) or break
    key = "#{id}:#{run_tag}:#{c['index']}"
    LLM_CALLS.replace_one({ _id: key }, c.merge("_id" => key, "scan_id" => id, "run" => run_tag, "at" => Time.now.utc), upsert: true)
    saved += 1
  end
  saved
rescue => e
  warn "[calls] #{e.class}: #{e.message}"
  saved
end

# Tokens this scan has spent on the LLM, over all its runs: { "input" =>, "output" =>, "calls" => } or nil.
def llm_usage(id)
  LLM_CALLS.aggregate([{ "$match" => { scan_id: id } },
                       { "$group" => { _id: nil, input: { "$sum" => "$input_tokens" }, output: { "$sum" => "$output_tokens" },
                                       calls: { "$sum" => 1 } } }]).first
end

# Rank the findings (highest score first), tally them, and save them on the scan with any other `fields`.
def save_findings(id, findings, fields = {})
  ranked = findings.sort_by { |f| [-(f["score"] || -1).to_i, VERDICT_ORDER.fetch(f["verdict"], 4), f["route"].to_s] }
                   .each_with_index.map { |f, i| f.merge("rank" => i + 1) }
  top = ranked.find { |f| %w[likely possible].include?(f["verdict"]) }&.slice("route", "score", "verdict")
  update(id, { "findings" => ranked, "verdicts" => ranked.map { |f| f["verdict"] }.tally, "top_finding" => top }.merge(fields))
  ranked
end

# The latest earlier scan of the same repo (any version), by the same person, whose route contexts were kept.
def previous_scan(doc)
  q = { "_id" => { "$ne" => doc["_id"] }, "repo_key" => doc["repo_key"], "created_at" => { "$lt" => doc["created_at"] },
        "routes.digest" => { "$exists" => true } }
  q["requested_by.email"] = doc["requested_by"]["email"] if doc["requested_by"]
  SCANS.find(q).sort(created_at: -1).limit(1).projection(routes: 1, findings: 1, created_at: 1, commit: 1).first
end

# Mark each route same / changed / new against the previous scan (in place), and take that scan's results for the
# identical ones. Returns [comparison summary or nil, reused findings].
def compare_with_previous(doc, routes)
  prev = previous_scan(doc) or return [nil, []]
  old = (prev["routes"] || []).to_h { |r| [r["route"], r["digest"]] }
  old_findings = (prev["findings"] || []).to_h { |f| [f["route"], f] }
  reused = []
  routes.each do |r|
    r["change"] = !old.key?(r["route"]) ? "new" : old[r["route"]] == r["digest"] ? "same" : "changed"
    f = old_findings[r["route"]]
    next unless r["change"] == "same" && f && f["verdict"] != "error"
    # keep pointing at the scan whose LLM call produced it, so its texts can still be opened
    reused << f.merge("reused_from" => prev["_id"], "llm" => f["llm"] && { "scan" => prev["_id"] }.merge(f["llm"]))
  end
  counts = routes.map { |r| r["change"] }.tally
  [{ "scan" => prev["_id"], "at" => prev["created_at"], "commit" => prev["commit"], "same" => counts["same"].to_i,
     "changed" => counts["changed"].to_i, "new" => counts["new"].to_i,
     "removed" => (old.keys - routes.map { |r| r["route"] }).size, "reused" => reused.size }, reused]
end

# The traced routes with their code, as analyze_bola.rb reads them, each with its index "i": from `scan_routes`, or
# the compressed trace of scans made before route contexts were kept. nil when neither is there.
def load_traces(id)
  docs = SCAN_ROUTES.find(scan_id: id).sort(i: 1).to_a
  if docs.any?
    docs.map do |d|
      { "i" => d["i"], "route" => d["route"], "handler" => d["handler"], "framework" => d["framework"],
        "input" => d["input"], "repo" => d["repo"], "source_text" => d["context"] }
    end
  elsif (saved = TRACES.find(_id: id).first)
    JSON.parse(Zlib::Inflate.inflate(saved["data"].data)).each_with_index.map { |t, i| t.merge("i" => i) }
  end
end

def trace_kept?(id) = !!(SCAN_ROUTES.find(scan_id: id).limit(1).first || TRACES.find(_id: id).first)

# Run analyze_bola.rb on these routes and return its report. Each LLM call is saved to LLM_CALLS as it finishes
# (even when the run fails or is canceled: those tokens were spent); with live: true, verdicts reach the page as well.
# `model` is a key of LLM.menu; without one, the server's own model is used.
def run_analyzer(id, traces, work, batch:, live: false, model: nil)
  trace_json = File.join(work, "trace.json")
  File.write(trace_json, JSON.generate(traces))
  report = File.join(work, "bola_report")
  partial = File.join(work, "partial.jsonl")
  calls = File.join(work, "calls.jsonl")
  started = File.join(work, "started.jsonl")
  tag = SecureRandom.hex(4)
  saved = 0
  watcher = Thread.new do
    loop do
      sleep 2
      saved = save_calls(id, tag, calls, saved) # before the verdicts, so a route shown as done has its texts
      next unless live
      save_started(id, started)
      save_partial(id, partial)
    end
  end
  ok, = run(id, { "MONGO_URL" => MONGO_URL }.merge(LLM.menu_env(model)),
            ruby_script("analyze_bola.rb", trace_json, "--out", report, "--batch", batch.to_s,
                        "--jobs", ANALYZE_JOBS.to_s, "--partial", partial, "--calls", calls, "--started", started),
            chdir: work, timeout: ANALYZE_TIMEOUT)
  raise "the analysis failed (see the log)" unless ok && File.file?("#{report}.json")
  JSON.parse(File.read("#{report}.json"))
ensure
  watcher&.kill
  save_calls(id, tag, calls, saved) if calls
end

# Routes of a scan the LLM can read: they have code (scans traced before `chars` was kept count as having it).
def routes_with_code(scan) = (scan["routes"] || []).reject { |r| r["chars"] == 0 }

# Routes of a scan that still need the LLM: they have code to read and no result yet (reused, or from a single run).
def routes_to_analyze(scan)
  have = (scan["findings"] || []).map { |f| f["route"] }
  routes_with_code(scan).reject { |r| have.include?(r["route"]) }
end

# The model the "Run the analysis" dropdown starts on, until the scan has one of its own (a key of LLM.menu).
ANALYSIS_DEFAULT_MODEL = "gpt-6-luna:decisions"

# 3. ANALYZE: the LLM scores every route that has no result yet, from the contexts kept in `scan_routes`.
# The model is the one picked under the "Run the analysis" button, kept on the scan as analysis_model (a key of LLM.menu).
def analyze(id)
  doc = SCANS.find(_id: id).first or return
  work = Dir.mktmpdir("analyze-")
  model = LLM.menu_key(doc["analysis_model"])
  update(id, "status" => "analyzing", "model" => LLM.menu_describe(model), "analysis_started_at" => Time.now.utc,
             "analysis_finished_at" => nil, "analysis_error" => nil, "partial_findings" => [], "partial_count" => 0, "reviewing" => [])
  traces = load_traces(id) or raise "the saved trace is gone; please scan the repo again"
  # rerun_all: every route again, replacing cached results (they stay until the new ones arrive, and if it fails)
  todo_routes = (doc["analysis_rerun_all"] ? routes_with_code(doc) : routes_to_analyze(doc)).map { |r| r["route"] }
  todo = traces.select { |t| todo_routes.include?(t["route"]) }
  kept = doc["analysis_rerun_all"] ? [] : doc["findings"] || []
  event(id, "Analysis started", "#{todo.size} routes to review#{kept.any? ? "; #{kept.size} already have results" : ''}" \
                                "#{doc['analysis_rerun_all'] ? ', cached results included' : ''}.", send_email: false)
  # analyze_bola.rb appends each batch's verdicts to a file as soon as the batch finishes; run_analyzer copies them
  # into the scan every 2 seconds so the page can show results while the rest are still being reviewed.
  append_log(id, "\n[analysis] #{todo.size} routes with #{LLM.menu_name(model)}\n")
  r = todo.empty? ? { "routes" => [], "usage" => {}, "model" => LLM.menu_describe(model) } :
                    run_analyzer(id, todo, work, batch: ANALYZE_BATCH, live: true, model: model)
  fresh = r["routes"].map { |f| f.slice(*FINDING_KEYS).merge("analyzed_at" => Time.now.utc) }
  now = SCANS.find(_id: id).projection(findings: 1).first["findings"] || []
  findings = save_findings(id, now.reject { |f| fresh.any? { |x| x["route"] == f["route"] } } + fresh,
                           "status" => "done", "model" => r["model"], "analysis_finished_at" => Time.now.utc, "partial_findings" => nil,
                           "reviewing" => nil)
  verdicts = findings.map { |f| f["verdict"] }.tally
  top = findings.select { |f| %w[likely possible].include?(f["verdict"]) }.first(10)
                .map { |f| "  #{f['score']}  #{f['verdict'].ljust(8)} #{f['route']}" }
  u = r["usage"] || {}
  event(id, "Analysis done: #{verdicts['likely'].to_i} likely, #{verdicts['possible'].to_i} possible BOLA",
        "#{fresh.size} routes scored by #{r['model']} in #{u['calls'].to_i} LLM calls " \
        "(#{u['input_tokens'].to_i} input / #{u['output_tokens'].to_i} output tokens)" \
        "#{findings.size > fresh.size ? "; #{findings.size - fresh.size} kept their earlier results" : ''}." \
        "#{top.any? ? "\n\nTop flagged routes:\n#{top.join("\n")}" : ''}")
rescue Canceled
  append_log(id, "\n[canceled]\n") rescue nil
  update(id, "status" => trace_kept?(id) ? "traced" : "failed", "partial_findings" => nil, "reviewing" => nil,
             "analysis_error" => "The analysis was canceled.")
rescue => e
  append_log(id, "\n[error] #{e.message}\n") rescue nil
  # The trace is still saved (unless it's gone), so the visitor can click again.
  update(id, "status" => (trace_kept?(id) ? "traced" : "failed"), "analysis_error" => e.message, "error" => e.message,
             "partial_findings" => nil, "reviewing" => nil)
  event(id, "Analysis failed", e.message)
ensure
  FileUtils.rm_rf(work) if work
  DB[:findings].delete_many(repo: doc["clone_path"]) if doc && doc["clone_path"] rescue nil # analyze_bola.rb's own copy
end

# One route, on its own: ask the LLM again and replace that route's result. Can be repeated any number of times.
# The model is the one chosen next to its Run button, kept on the scan as route_models.<i> (a key of LLM.menu).
def analyze_route(id, i)
  doc = SCANS.find(_id: id).first or return
  SCANS.update_one({ _id: id }, { "$set" => { "route_jobs.#{i}" => "running", "route_started.#{i}" => Time.now.utc } })
  t = load_traces(id)&.find { |x| x["i"] == i } or raise "this route's code is gone; please scan the repo again"
  work = Dir.mktmpdir("route-")
  model = LLM.menu_key(doc.dig("route_models", i.to_s))
  append_log(id, "\n[route] analyzing #{t['route']} on its own with #{LLM.menu_name(model)}\n")
  r = run_analyzer(id, [t], work, batch: 1, model: model)
  f = r["routes"].first&.slice(*FINDING_KEYS) or raise "the LLM returned no result for this route"
  now = SCANS.find(_id: id).projection(findings: 1).first["findings"] || []
  # The scan's model is the full analysis's; one route run with another model doesn't change it.
  findings = save_findings(id, now.reject { |x| x["route"] == t["route"] } + [f.merge("analyzed_at" => Time.now.utc)],
                           doc["model"] ? {} : { "model" => r["model"] })
  # A scan waiting for its analysis is done once every route has a result.
  if SCANS.find(_id: id, status: "traced").first && routes_to_analyze(doc.merge("findings" => findings)).empty?
    update(id, "status" => "done", "analysis_finished_at" => Time.now.utc)
  end
  u = r["usage"] || {}
  event(id, "Route analyzed: #{t['route']} (#{r['model']})", "#{f['verdict']}, score #{f['score'] || '-'} " \
                                             "(#{u['input_tokens'].to_i} input / #{u['output_tokens'].to_i} output tokens).", send_email: false)
rescue Canceled
  append_log(id, "\n[canceled]\n") rescue nil
rescue => e
  append_log(id, "\n[error] #{e.message}\n") rescue nil
  SCANS.update_one({ _id: id }, { "$set" => { "route_errors.#{i}" => e.message[0, 300] } })
ensure
  SCANS.update_one({ _id: id }, { "$unset" => { "route_jobs.#{i}" => "", "route_started.#{i}" => "" } })
  FileUtils.rm_rf(work) if work
  DB[:findings].delete_many(repo: doc["clone_path"]) if doc && doc["clone_path"] rescue nil
end

# After a restart (Heroku restarts dynos daily) the queue is empty. A trace can't resume (its clone is
# gone), but an analysis can: its trace is still saved, so put it back to "traced" for another click.
SCANS.update_many({ status: { "$in" => %w[queued cloning tracing] } },
                  { "$set" => { status: "failed", error: "the server restarted during the scan; please scan again" } })
SCANS.update_many({ status: { "$in" => %w[analysis_queued analyzing] } },
                  { "$set" => { status: "traced", analysis_error: "the server restarted during the analysis; please run it again" } })
SCANS.update_many({ route_jobs: { "$exists" => true } }, { "$unset" => { route_jobs: "", route_started: "" } })

# One worker runs the jobs in order: [:trace, id], [:analyze, id], or [:route, id, i]. A job whose scan was
# canceled while it waited is skipped.
Thread.new do
  loop do
    kind, id, i = JOBS.pop
    begin
      doc = SCANS.find(_id: id).projection(status: 1, route_jobs: 1).first
      wanted = { trace: doc && doc["status"] == "queued", analyze: doc && doc["status"] == "analysis_queued",
                 route: doc && doc.dig("route_jobs", i.to_s) == "queued" }[kind]
      next unless wanted
      set_cancel(id, false)
      RUNNING.replace(id: id, kind: kind, i: i)
      case kind
      when :analyze then analyze(id)
      when :route then analyze_route(id, i)
      else scan(id)
      end
    rescue => e
      warn "[worker] #{kind} #{id}: #{e.class}: #{e.message}"
    ensure
      RUNNING.clear
      set_cancel(id, false)
    end
  end
end

# ─────────────────────────── web ───────────────────────────

set :bind, "0.0.0.0"
set :port, Integer(ENV.fetch("PORT", "4567"))
set :server, "puma"

# web/dev sets LIVE_RELOAD=1: pages poll /__live and reload when the server restarts with a new boot id.
LIVE_RELOAD = ENV["LIVE_RELOAD"] == "1"
BOOT_ID = SecureRandom.hex(6)
if LIVE_RELOAD
  get "/__live" do
    cache_control :no_store
    content_type :text
    BOOT_ID
  end
end

# ─────────────────────────── sign in with Google ───────────────────────────
# With GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET set, every page needs a Google sign-in (OpenID Connect,
# authorization-code flow, no extra gems). Without them the site is open and scans are "anonymous".

GOOGLE_CLIENT_ID     = ENV["GOOGLE_CLIENT_ID"].to_s.strip
GOOGLE_CLIENT_SECRET = ENV["GOOGLE_CLIENT_SECRET"].to_s.strip
AUTH_ON              = !GOOGLE_CLIENT_ID.empty? && !GOOGLE_CLIENT_SECRET.empty?
ALLOWED_EMAILS       = ENV["ALLOWED_EMAILS"].to_s.downcase.split(",").map(&:strip).reject(&:empty?)
ALLOWED_DOMAINS      = ENV["ALLOWED_DOMAINS"].to_s.downcase.split(",").map(&:strip).reject(&:empty?)
USERS                = DB[:users] # one document per person who signed in
CONTACTS             = DB[:contacts] # messages sent through the contact form
# Admins see every user's scans; everyone else sees only their own.
ADMIN_EMAILS         = ENV.fetch("ADMIN_EMAILS", "sella.rafaeli@gmail.com").downcase.split(",").map(&:strip).reject(&:empty?)
SCANS.indexes.create_one("requested_by.email" => 1, created_at: -1)
# With sign-in on, only these open without it: the landing page ("/", which shows the scan form once signed in)
# and its contact form, the sign-in page (/login) and the sign-in flow itself. Images under /img/ stay open too,
# since the landing page shows them. Everything else (white paper, blog, Privacy Policy, Terms, links to other
# sites) sends a signed-out visitor to /login.
PUBLIC_PATHS         = %w[/ /login /logout /auth/google /auth/google/callback /__live /contact].freeze
PUBLIC_PREFIXES      = %w[/img/].freeze
# Links to other sites go through /go/<name>, which needs a sign-in like any page and records the click as a visit.
EXTERNAL_LINKS = { "github" => "https://github.com/sellarafaeli/ai_sast", "variablee" => "https://variablee.com",
                   "blog-post" => "https://sellarafaeli.com/blog/ai_native_sast_for_idor_bola" }.freeze
LINKS = { whitepaper: "/whitepaper", blog: "/blog", blog_post: "/go/blog-post", github: "/go/github",
          variablee: "/go/variablee" }.freeze
if AUTH_ON
  warn "[auth] Google sign-in is ON#{ALLOWED_DOMAINS.any? || ALLOWED_EMAILS.any? ? " (only #{(ALLOWED_DOMAINS + ALLOWED_EMAILS).join(', ')})" : ''}"
else
  warn "[auth] Google sign-in is OFF: GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET not set, so the site is open to anyone"
end

# The cookie session holds only who is signed in. Sinatra needs a 64+ character secret, so hash whatever
# SESSION_SECRET is; without one, a random secret signs everyone out on every restart.
set :sessions, same_site: :lax, httponly: true, expire_after: 30 * 24 * 3600,
               secure: ENV["RACK_ENV"] == "production"
set :session_secret, Digest::SHA512.hexdigest(ENV.fetch("SESSION_SECRET") { SecureRandom.hex(64) })

def email_allowed?(email)
  return true if ALLOWED_EMAILS.empty? && ALLOWED_DOMAINS.empty?
  ALLOWED_EMAILS.include?(email) || ALLOWED_DOMAINS.include?(email.split("@").last)
end

# Sinatra normally serves public/ files before any filter runs, which would let /whitepaper.html and
# /whitepaper.pdf skip sign-in. So files are served here instead, after the sign-in check.
set :static, false

# The path is decoded and its ".." resolved first, so /img/../whitepaper.pdf can't pass as an image.
def public_path?(path)
  path = Rack::Utils.clean_path_info(Rack::Utils.unescape_path(path))
  PUBLIC_PATHS.include?(path) || PUBLIC_PREFIXES.any? { |pre| path.start_with?(pre) }
end

# Local development shortcut: with SELLA=true, every request is signed in as DEV_SIGNIN_EMAIL, no Google needed.
# Never in production: it's ignored when RACK_ENV or APP_ENV is "production", or on Heroku (which sets DYNO).
PRODUCTION = [ENV["RACK_ENV"], ENV["APP_ENV"]].include?("production") || ENV.key?("DYNO")
DEV_SIGNIN_EMAIL = "sella.rafaeli@gmail.com"
DEV_SIGNIN = if ENV["SELLA"] == "true" && !PRODUCTION
               known = USERS.find(_id: DEV_SIGNIN_EMAIL).first || {} # name and picture from a real sign-in, if any
               { "email" => DEV_SIGNIN_EMAIL, "name" => known["name"] || DEV_SIGNIN_EMAIL, "picture" => known["picture"] }
             end
if DEV_SIGNIN
  warn "[auth] SELLA=true: every request is signed in as #{DEV_SIGNIN_EMAIL} (local development only)"
elsif ENV["SELLA"] == "true"
  warn "[auth] SELLA=true is ignored: this is production"
end

before do
  session[:user] = DEV_SIGNIN if DEV_SIGNIN && session[:user] != DEV_SIGNIN
  if AUTH_ON && !session[:user] && !public_path?(request.path_info)
    session[:return_to] = request.fullpath if request.get?
    session[:login_required] = request.get? ? request.path_info : "" # the sign-in page says what they tried to open
    redirect to("/login")
  end
  static! if request.get? || request.head? # a file in public/: send it and stop here
end

get "/login" do
  redirect to("/") if session[:user] || !AUTH_ON
  @error = params[:error]
  @login_required = session.delete(:login_required) # shown once, right after a page sent them here
  @title = "Sign in"
  erb :login
end

# The header's Sign out button posts here; a plain link to /logout works too.
%w[get post].each do |verb|
  send(verb, "/logout") do
    session.clear
    redirect to("/")
  end
end

# A link to another site (EXTERNAL_LINKS). The sign-in check above runs first; the click is recorded, then followed.
get "/go/:name" do
  url = EXTERNAL_LINKS[params[:name]] or halt(404, "No such link")
  begin
    record_visit
  rescue => e
    warn "[visit] #{e.class}: #{e.message}"
  end
  redirect url
end

# Privacy Policy and Terms of Service. Each section is [heading, text] or [heading, [bullet, ...]].
# Keep these in step with what the app really stores and sends (see web/README.md "What's stored").
LEGAL_UPDATED = "November 11, 2026"
LEGAL = {
  "privacy" => {
    title: "Privacy Policy",
    intro: "This policy explains what Variablee collects when you use Variablee Code, how we use it, and the choices you have. Variablee Code is operated by Variablee (\"we\", \"us\").",
    sections: [
      ["Information we collect", [
        "Account information. When you sign in with Google we receive your name, email address and profile picture. We record when you first and last signed in and how many times.",
        "Scan information. For each scan we store the repository URL you submit, the commit scanned, who started the scan and who ran its analysis, timestamps, a log of the scan, and its results: the routes found, their call trees, and the findings, which can include short excerpts of the scanned code.",
        "Repository code. We clone the public repository you submit to analyze it. The clone is deleted as soon as the trace finishes. The trace of each route, including that route's code, is kept until you run the analysis (or until the scan is deleted), then deleted.",
        "Usage information. We record the pages you open on our site, with the time, your IP address, browser and the page you came from, to understand how the service is used. Our team is notified of visits.",
        "Contact requests. When you write to us through the contact form we receive your name, email address, company (if given) and message, and the page and IP address it was sent from.",
        "Technical information. We use a single cookie to keep you signed in. Our servers keep standard logs (such as IP addresses and request times) for security and troubleshooting."
      ]],
      ["How we use information", [
        "To run the scans you request and show you their results.",
        "To operate, secure and improve Variablee Code, including notifying our team when scans are started and completed.",
        "To reply to messages you send us, and to communicate with you about the service.",
        "To understand how the site is used, including a daily summary of activity for our team."
      ]],
      ["AI analysis",
        "When you run an analysis, the traced code of each route is sent to a large language model provider (Anthropic or OpenAI) through its API to evaluate it. These providers process the code under their API terms. We do not send your account information to them."],
      ["Service providers", [
        "Google, for sign-in.",
        "Our hosting and database providers, which store the application and its data.",
        "Postmark, which delivers notification emails to our team.",
        "Google Fonts, which serves the fonts our pages use."
      ]],
      ["Who can see your scans",
        "Your scans and their results are visible to you and to Variablee administrators. They are not visible to other users. We do not sell your information."],
      ["Retention",
        "We keep your account information and scan results until you ask us to delete them. Repository clones are deleted when tracing ends, and stored traces are deleted once their analysis completes."],
      ["Your choices and rights",
        "You can ask us to access, correct, export or delete your information at any time. Depending on where you live, you may have additional rights under laws such as the GDPR or CCPA; we will honor them."],
      ["Security",
        "Data is transmitted over HTTPS, sign-in uses Google's OpenID Connect, and each user can access only their own scans. No system is perfectly secure, and we cannot guarantee absolute security."],
      ["Changes to this policy",
        "We may update this policy. When we do, we will change the date at the top of this page."],
      ["Contact",
        "Questions or requests about privacy: contact us through variablee.com."]
    ]
  },
  "tos" => {
    title: "Terms of Service",
    intro: "These terms govern your use of Variablee Code, a service operated by Variablee. By signing in or using the service, you agree to them.",
    sections: [
      ["The service",
        "Variablee Code analyzes source code to find potential security vulnerabilities. It is offered free of charge as a research preview. We may change, suspend or discontinue any part of it at any time."],
      ["Your account",
        "You sign in with a third-party identity provider. You are responsible for activity under your account and for keeping access to it secure."],
      ["Acceptable use", [
        "Only scan code that you own or are authorized to analyze.",
        "Do not use the service, or its results, to attack, exploit or gain unauthorized access to any system.",
        "If you find a vulnerability in code you do not own, report it responsibly to its maintainers.",
        "Do not attempt to disrupt, overload, probe or reverse engineer the service, or to access other users' data."
      ]],
      ["Your code and results",
        "You keep all rights to your code. You grant us a limited license to copy, store and process it, including through third-party AI providers, solely to provide the service to you. Scan results are provided for your use."],
      ["Automated results",
        "Findings are automated estimates produced from a static analysis of the code and AI review. They may be incomplete or wrong, and they are a triage aid for expert review, not proof that a vulnerability exists or does not exist."],
      ["Intellectual property",
        "The service, including its algorithms, software and content, belongs to Variablee and its licensors. Components we publish as open source are licensed under their own licenses."],
      ["Disclaimer",
        "The service is provided \"as is\" and \"as available\", without warranties of any kind, express or implied, including fitness for a particular purpose and non-infringement."],
      ["Limitation of liability",
        "To the fullest extent permitted by law, Variablee will not be liable for any indirect, incidental, special, consequential or punitive damages, or for any loss of data, profits or revenue, arising from your use of the service."],
      ["Termination",
        "You may stop using the service at any time. We may suspend or end your access if you breach these terms or to protect the service or others."],
      ["Changes to these terms",
        "We may update these terms. When we do, we will change the date at the top of this page; continuing to use the service means you accept the updated terms."],
      ["Contact",
        "Questions about these terms: contact us through variablee.com."]
    ]
  }
}.freeze

%w[privacy tos terms].each do |page|
  get "/#{page}" do
    @legal = LEGAL.fetch(page == "terms" ? "tos" : page)
    @title = @legal[:title]
    erb :legal
  end
end

# ── contact form (bottom of every page) ──
# Saved to Mongo `contacts` and emailed to NOTIFY_EMAIL with Reply-To set to the sender.
# Spam guards: a hidden "website" field that people leave empty, and at most 5 messages per IP per hour.
CONTACT_HITS = Hash.new { |h, k| h[k] = [] }
CONTACT_LOCK = Mutex.new

def contact_rate_limited?(ip)
  CONTACT_LOCK.synchronize do
    hits = CONTACT_HITS[ip].select! { |t| t > Time.now - 3600 } || CONTACT_HITS[ip]
    return true if hits.size >= 5
    hits << Time.now
    false
  end
end

post "/contact" do
  back = params[:back].to_s
  back = "/" unless back.start_with?("/") && !back.start_with?("//")
  back = back.split("#").first
  redirect to("#{back}#contact") unless params[:website].to_s.empty? # bot filled the hidden field: drop silently

  f = %w[name email company message].to_h { |k| [k, params[k].to_s.strip] }
  error =
    if f["name"].empty? || f["name"].size > 100 then "Please enter your name."
    elsif !f["email"].match?(/\A[^@\s]+@[^@\s]+\.[^@\s]+\z/) || f["email"].size > 200 then "Please enter a valid work email."
    elsif f["company"].size > 150 then "Company name is too long."
    elsif f["message"].size < 10 then "Please write a short message (at least 10 characters)."
    elsif f["message"].size > 5000 then "Please keep your message under 5,000 characters."
    elsif contact_rate_limited?(request.ip) then "Too many messages from your network. Please try again in an hour."
    end
  if error
    session[:contact] = { "error" => error, "values" => f }
    redirect to("#{back}#contact")
  end

  CONTACTS.insert_one(f.merge("created_at" => Time.now.utc, "ip" => request.ip, "page" => back,
                              "signed_in_as" => current_user&.dig("email")))
  who = f["company"].empty? ? f["name"] : "#{f['name']} (#{f['company']})"
  postmark_send("Variablee Code · Contact request from #{who}",
                ["New message from the contact form.", "Name: #{f['name']}", "Email: #{f['email']}",
                 "Company: #{f['company'].empty? ? '-' : f['company']}", "Message:\n#{f['message']}",
                 "Sent from: #{request.base_url}#{back}", "— Variablee Code"].join("\n\n"),
                reply_to: f["email"])
  session[:contact] = { "sent" => true }
  redirect to("#{back}#contact")
end

# ── page visits: recorded, and emailed to NOTIFY_EMAIL ──
# Every HTML page served is saved in `visits`. One email per visit by a signed-in user, except repeats of the
# same page within VISIT_EMAIL_QUIET minutes (a running scan's page reloads itself every 3 seconds) and obvious
# bots. Signed-out visits are recorded but never emailed. VISIT_EMAILS=0 turns the emails off.
VISITS = DB[:visits]
VISITS.indexes.create_one(created_at: -1)
VISITS.indexes.create_one(visitor: 1, path: 1, created_at: -1)
VISIT_EMAILS = ENV["VISIT_EMAILS"] != "0"
VISIT_EMAIL_QUIET = Integer(ENV.fetch("VISIT_EMAIL_QUIET", "10")) # minutes
BOT_UA = /bot|crawl|spider|slurp|preview|monitor|headless|curl|wget|python-requests|go-http|uptime|pingdom/i
NO_VISIT = %r{\A/(__live|auth/|logout)|/live\z|/route/\d+\z|\.json\z} # /route/<i>: texts opened from the routes table

after do
  # pages only: Sinatra adds the default text/html type after this filter runs, so an unset type is a page too
  type = response.content_type.to_s
  next unless request.get? && response.status == 200 && (type.empty? || type.start_with?("text/html"))
  next if request.path_info.match?(NO_VISIT)
  record_visit
rescue => e
  warn "[visit] #{e.class}: #{e.message}"
end

helpers do
  def record_visit
    user = current_user
    ua = request.user_agent.to_s[0, 300]
    visitor = user ? user["email"] : Digest::SHA256.hexdigest("#{request.ip}|#{ua}")[0, 16]
    path = request.fullpath[0, 300]
    now = Time.now.utc
    bot = ua.match?(BOT_UA)
    repeat = VISITS.find(visitor: visitor, path: path, created_at: { "$gt" => now - VISIT_EMAIL_QUIET * 60 }).limit(1).first
    emailed = VISIT_EMAILS && user && !bot && !repeat # only signed-in visitors are emailed
    VISITS.insert_one(created_at: now, path: path, visitor: visitor, user_email: user&.dig("email"), user_name: user&.dig("name"),
                      ip: request.ip, user_agent: ua, referrer: request.referer.to_s[0, 300], bot: bot, emailed: emailed)
    return unless emailed
    postmark_send("Variablee Code · Visit: #{path} by #{user['name']}",
                  ["#{user['name']} <#{user['email']}> opened #{request.base_url}#{path}",
                   "Time: #{now.strftime('%Y-%m-%d %H:%M:%S UTC')}",
                   "Came from: #{request.referer.to_s.empty? ? '(direct)' : request.referer}",
                   "Browser: #{ua.empty? ? '-' : ua}",
                   "— Variablee Code"].join("\n\n"))
  end
end

# ── daily summary email ──
# Once a day at DAILY_SUMMARY_HOUR (UTC), email NOTIFY_EMAIL what happened in the last 24 hours. A background
# thread checks every 10 minutes; `meta.daily_summary` remembers the last day sent, so a restart doesn't resend,
# and a server that was asleep at that hour sends it when it wakes. DAILY_SUMMARY=0 turns it off.
META = DB[:meta]
DAILY_SUMMARY = ENV["DAILY_SUMMARY"] != "0"
DAILY_SUMMARY_HOUR = Integer(ENV.fetch("DAILY_SUMMARY_HOUR", "6"))

def daily_summary_text(from, to)
  fmt = ->(t) { t.utc.strftime("%b %-d %H:%M UTC") }
  visits = VISITS.find(created_at: { "$gte" => from, "$lt" => to }, bot: { "$ne" => true }).to_a
  people = visits.group_by { |v| v["visitor"] }
  named = visits.filter_map { |v| v["user_email"] && "#{v['user_name']} <#{v['user_email']}>" }.tally.sort_by { |_, n| -n }
  pages = visits.map { |v| v["path"].split("?").first }.tally.sort_by { |_, n| -n }.first(10)
  refs = visits.map { |v| v["referrer"].to_s }.reject { |r| r.empty? || r.include?("/scans/") }.map { |r| r[%r{\Ahttps?://([^/?#]+)}, 1] || r }.tally.sort_by { |_, n| -n }.first(5)
  new_users = USERS.find(first_login_at: { "$gte" => from, "$lt" => to }).to_a
  scans = SCANS.find(created_at: { "$gte" => from, "$lt" => to }).sort(created_at: 1)
               .projection(repo_url: 1, status: 1, requested_by: 1, route_count: 1, verdicts: 1, error: 1, created_at: 1).to_a
  analyzed = SCANS.count_documents(analysis_finished_at: { "$gte" => from, "$lt" => to })
  contacts = CONTACTS.find(created_at: { "$gte" => from, "$lt" => to }).sort(created_at: 1).to_a
  bots = VISITS.count_documents(created_at: { "$gte" => from, "$lt" => to }, bot: true)

  out = ["Variablee Code — daily summary", "#{fmt.(from)} to #{fmt.(to)}", ""]
  out << "VISITS: #{visits.size} page views from #{people.size} visitors (#{named.size} signed in)#{bots.positive? ? "; #{bots} more from bots" : ''}"
  out += named.first(15).map { |w, n| "  #{w}: #{n} pages" }
  out << "Top pages:" if pages.any?
  out += pages.map { |p, n| "  #{n.to_s.rjust(4)}  #{p}" }
  out << "Came from: #{refs.map { |r, n| "#{r} (#{n})" }.join(', ')}" if refs.any?
  out << ""
  out << "NEW USERS: #{new_users.size}"
  out += new_users.map { |u| "  #{u['name']} <#{u['_id']}>" }
  out << ""
  out << "SCANS: #{scans.size} started, #{analyzed} analyses finished"
  scans.each do |s|
    v = s["verdicts"]
    result = if v then "#{v['likely'].to_i} likely, #{v['possible'].to_i} possible of #{s['route_count']} routes"
             elsif s["status"] == "failed" then "failed: #{s['error'].to_s[0, 80]}"
             else "#{s['status']}#{s['route_count'] ? ", #{s['route_count']} routes" : ''}"
             end
    by = s["requested_by"] ? s["requested_by"]["email"] : "anonymous"
    out << "  #{fmt.(s['created_at'])}  #{repo_name(s['repo_url']).first}  by #{by}  — #{result}"
  end
  out << ""
  out << "CONTACT MESSAGES: #{contacts.size}"
  contacts.each do |c|
    out << "  #{c['name']} <#{c['email']}>#{c['company'].to_s.empty? ? '' : " (#{c['company']})"}: #{c['message'].to_s.gsub(/\s+/, ' ')[0, 200]}"
  end
  out << "" << "— Variablee Code"
  out.join("\n")
end

# Send the summary for the 24 hours ending at today's DAILY_SUMMARY_HOUR, once that hour has passed.
def maybe_send_daily_summary(now = Time.now.utc)
  return unless DAILY_SUMMARY && !ENV["POSTMARK_API_TOKEN"].to_s.empty?
  due = Time.utc(now.year, now.month, now.day, DAILY_SUMMARY_HOUR)
  return if now < due
  day = due.strftime("%Y-%m-%d")
  before = META.find_one_and_update({ _id: "daily_summary" }, { "$set" => { "last" => day, "sent_at" => now } },
                                    upsert: true, return_document: :before)
  return if before && before["last"] == day # already sent today
  postmark_send("Variablee Code · Daily summary for #{(due - 86_400).strftime('%b %-d')}–#{due.strftime('%b %-d')}",
                daily_summary_text(due - 86_400, due))
end

Thread.new do
  loop do
    begin
      maybe_send_daily_summary
    rescue => e
      warn "[summary] #{e.class}: #{e.message}"
    end
    sleep 600
  end
end

# Admins: preview the last 24 hours' summary, or send it now (?send=1).
# The token prices this server uses for costs (see pricing.rb), as JSON.
get "/admin/pricing" do
  halt 404 unless admin?
  content_type :json
  JSON.pretty_generate(Pricing.table || { "error" => "no prices yet: the first fetch hasn't finished or failed (see the server log)" })
end

get "/admin/daily-summary" do
  halt 404 unless admin?
  now = Time.now.utc
  text = daily_summary_text(now - 86_400, now)
  if params[:send] == "1"
    postmark_send("Variablee Code · Summary of the last 24 hours (sent by hand)", text)
    text = "[sent to #{NOTIFY_EMAIL}]\n\n#{text}"
  end
  content_type :text
  text
end

# Research index: the white paper and blog posts.
POSTS = [
  { kind: "White paper", date: "November 2026", url: "/whitepaper", external: false,
    title: "Route-Sliced Context: Scalable LLM-Based Detection of Broken Object-Level Authorization in Large Codebases",
    by: "Variablee research team",
    summary: "The core algorithm behind Variablee Code: why BOLA is a route-local property, how we build a bounded context slice for every route across nine frameworks, and how it performs on 25 documented vulnerabilities (24 detected, one false positive on 28 known-safe routes)." },
  { kind: "Blog", date: "November 9, 2026", url: LINKS[:blog_post], external: true,
    title: "AI-native SAST for IDOR / BOLA",
    by: "Sella Rafaeli, Security Research Lead",
    summary: "Why AI code review runs out of context on large codebases, how narrowing it to one route at a time solves that, and how we benchmark the scanner on applications with known, published vulnerabilities." }
].freeze

get "/blog" do
  @title = "Blog"
  erb :blog
end

# The white paper: a standalone academic page (public/whitepaper.html) and its PDF (public/whitepaper.pdf,
# rebuilt with web/build_whitepaper_pdf).
get "/whitepaper" do
  send_file File.join(settings.public_folder, "whitepaper.html")
end

# Step 1: send the visitor to Google, with a one-time `state` to match on the way back.
get "/auth/google" do
  halt 404 unless AUTH_ON
  session[:oauth_state] = SecureRandom.hex(16)
  query = URI.encode_www_form(client_id: GOOGLE_CLIENT_ID, redirect_uri: "#{request.base_url}/auth/google/callback",
                              response_type: "code", scope: "openid email profile",
                              state: session[:oauth_state], prompt: "select_account")
  redirect "https://accounts.google.com/o/oauth2/v2/auth?#{query}"
end

# Step 2: Google sends the visitor back with a code; trade it for an ID token naming who they are.
get "/auth/google/callback" do
  halt 404 unless AUTH_ON
  fail_login = ->(msg) { redirect to("/login?error=" + Rack::Utils.escape(msg)) }
  expected = session.delete(:oauth_state)
  fail_login.("Sign-in was cancelled.") if params[:error]
  fail_login.("Sign-in expired, please try again.") if expected.nil? || !Rack::Utils.secure_compare(expected, params[:state].to_s)

  res = Net::HTTP.post_form(URI("https://oauth2.googleapis.com/token"),
                            code: params[:code].to_s, client_id: GOOGLE_CLIENT_ID, client_secret: GOOGLE_CLIENT_SECRET,
                            redirect_uri: "#{request.base_url}/auth/google/callback", grant_type: "authorization_code")
  unless res.is_a?(Net::HTTPSuccess)
    warn "[auth] token exchange failed #{res.code}: #{res.body}"
    fail_login.("Google sign-in failed, please try again.")
  end
  # The ID token came straight from Google over TLS, so its claims can be read without checking the signature
  # (OpenID Connect Core 3.1.3.7); still check it was issued for this app.
  claims = JSON.parse(JSON.parse(res.body)["id_token"].to_s.split(".")[1].to_s.tr("-_", "+/").unpack1("m"))
  fail_login.("Google sign-in failed, please try again.") unless claims["aud"] == GOOGLE_CLIENT_ID &&
    %w[accounts.google.com https://accounts.google.com].include?(claims["iss"]) && claims["exp"].to_i > Time.now.to_i
  email = claims["email"].to_s.downcase
  fail_login.("Your Google account has no verified email.") unless claims["email_verified"] && !email.empty?
  fail_login.("#{email} isn't allowed to use this site.") unless email_allowed?(email)

  user = { "email" => email, "name" => claims["name"] || email, "picture" => claims["picture"] }
  now = Time.now.utc
  USERS.update_one({ _id: email }, { "$set" => user.merge("last_login_at" => now),
                                     "$setOnInsert" => { "first_login_at" => now }, "$inc" => { "logins" => 1 } },
                   upsert: true)
  return_to = session.delete(:return_to).to_s
  session.clear # new session id after sign-in
  session[:user] = user
  redirect to(return_to.start_with?("/") && !return_to.start_with?("//") ? return_to : "/")
end

helpers do
  def h(s) = Rack::Utils.escape_html(s.is_a?(Array) ? s.join("; ") : s.to_s)

  # The signed-in Google user ({ email, name, picture }), or nil when sign-in is off.
  def current_user = session[:user]
  # For links to other sites: a new tab once signed in; signed out, the link leads to /login, so stay in this tab.
  def new_tab = AUTH_ON && !current_user ? "" : 'target="_blank" rel="noopener"'
  def admin? = !AUTH_ON || ADMIN_EMAILS.include?(current_user&.dig("email").to_s) # sign-in off (local dev): everyone sees all

  # The Mongo filter for the scans this visitor may see.
  def visible_scans = admin? ? {} : { "requested_by.email" => current_user&.dig("email").to_s }

  # One scan, or 404 when it doesn't exist or isn't theirs (404, not 403, so ids of other people's scans don't leak).
  def find_scan!(id) = SCANS.find(visible_scans.merge(_id: id.to_s)).first || halt(404, "No such scan")
  def who(user = current_user) = user ? "#{user['name']} (#{user['email']})" : "Someone (anonymous)"
  def user_name(user) = user ? (user["name"] || user["email"]) : "anonymous"
  def when_s(t) = t ? t.utc.strftime("%b %-d, %H:%M UTC") : ""
  def present?(v) = !(v.nil? || (v.respond_to?(:empty?) && v.empty?))
  def num(n) = n.to_i.to_s.reverse.scan(/\d{1,3}/).join(",").reverse.then { |t| n.to_i.negative? ? "-#{t}" : t } # 12345 -> "12,345"

  def duration(from, to)
    return "" unless from
    secs = ((to || Time.now.utc) - from).round
    secs < 60 ? "#{secs}s" : "#{secs / 60}m #{secs % 60}s"
  end
  def took(scan) = duration(scan["started_at"], scan["finished_at"])                       # clone + trace
  def analysis_took(scan) = duration(scan["analysis_started_at"], scan["analysis_finished_at"])

  STATUS_LABEL = { "queued" => "Waiting", "cloning" => "Cloning", "tracing" => "Tracing", "traced" => "Ready to analyze",
                   "analysis_queued" => "Analysis waiting", "analyzing" => "Analyzing", "done" => "Done", "failed" => "Failed",
                   "canceled" => "Canceled" }.freeze
  def status_pill(status) = %(<span class="pill pill-#{h status}">#{h STATUS_LABEL.fetch(status, status)}</span>)

  # Stepper: which step is current (0 waiting .. 4 done)
  def step_index(status)
    { "queued" => 0, "cloning" => 1, "tracing" => 2, "traced" => 3, "analysis_queued" => 3, "analyzing" => 3, "done" => 4 }.fetch(status, -1)
  end

  def llm_calls(routes) = (routes / ANALYZE_BATCH.to_f).ceil

  # [batches done, total] while the LLM step runs, from analyze_bola.rb's log lines (of its latest run)
  def analysis_progress(log)
    log = log.to_s
    start = log.rindex("[batch] ") or return nil
    total = log[start..][/\[batch\] (\d+) LLM calls/, 1]&.to_i
    total && [log[start..].scan(/\[ask\] batch \d+\//).size, total]
  end

  # Whether the scan has something running now (:running) or waiting in the queue (:pending), or nil;
  # with a short description of what.
  def activity(scan)
    st, jobs = scan["status"], (scan["route_jobs"] || {})
    if %w[cloning tracing analyzing].include?(st) then [:running, STATUS_LABEL[st]]
    elsif jobs.value?("running") then [:running, "Analyzing 1 route#{jobs.size > 1 ? " (+#{jobs.size - 1} waiting)" : ''}"]
    elsif %w[queued analysis_queued].include?(st) then [:pending, STATUS_LABEL[st]]
    elsif jobs.any? then [:pending, "#{jobs.size} route#{jobs.size == 1 ? '' : 's'} waiting"]
    end
  end

  def verdict_counts(scan) = scan["verdicts"] || (scan["findings"] || []).map { |f| f["verdict"] }.tally

  def score_color(score)
    s = score.to_i
    s >= 70 ? "var(--red)" : s >= 40 ? "var(--amber)" : "var(--muted)"
  end
end

get "/" do
  if AUTH_ON && !current_user # signed out: the landing page
    @error = params[:error]
    @title = "AI SAST for the Enterprise"
    return erb(:landing)
  end
  @scans = SCANS.find(visible_scans).sort(created_at: -1).limit(15).projection(log: 0, tree: 0, routes: 0, findings: 0, events: 0).to_a
  @error = params[:error]
  @analysis_off = analysis_off_reason
  erb :index
end

post "/scans" do
  url = valid_repo_url(params[:repo_url])
  unless url
    hosts = ALLOWED_HOSTS.include?("*") ? "any host" : ALLOWED_HOSTS.join(", ")
    redirect to("/?error=" + Rack::Utils.escape("Enter a public https repo URL, like https://github.com/owner/repo (allowed: #{hosts})"))
  end
  # Same repo already waiting or running: show that scan instead of starting another.
  if (existing = SCANS.find(visible_scans.merge(repo_url: url, status: { "$in" => ACTIVE })).first)
    redirect to("/scans/#{existing['_id']}")
  end
  if JOBS.size >= MAX_QUEUE
    redirect to("/?error=" + Rack::Utils.escape("Too many scans are waiting. Please try again in a few minutes."))
  end
  id = SecureRandom.hex(8)
  SCANS.insert_one(_id: id, repo_url: url, repo_key: repo_key(url), status: "queued", created_at: Time.now.utc, log: "", events: [],
                   base_url: request.base_url, # for links in the emails
                   requested_by: current_user)
  event(id, "Scan requested", "#{who} asked to scan #{url}. #{JOBS.size} scan(s) ahead of it.", by: current_user)
  JOBS << [:trace, id]
  redirect to("/scans/#{id}")
end

# The second button: run the LLM analysis on a finished trace. On a scan that's done it runs again: only routes without
# a result, or with rerun_all=1 every route, cached results (reused from the previous scan, or from a single run) included.
post "/scans/:id/analyze" do
  scan = find_scan!(params[:id])
  rerun = params[:rerun_all] == "1"
  if %w[traced done].include?(scan["status"]) && !analysis_off_reason && JOBS.size < MAX_QUEUE && trace_kept?(scan["_id"])
    # Only one click wins: the update matches only while the scan is still in the status it was read in.
    res = SCANS.update_one({ _id: scan["_id"], status: scan["status"] },
                           { "$set" => { status: "analysis_queued", analysis_requested_by: current_user,
                                         analysis_model: LLM.menu_key(params[:model]), analysis_rerun_all: rerun,
                                         analysis_note: nil } })
    if res.modified_count == 1
      todo = (rerun ? routes_with_code(scan) : routes_to_analyze(scan)).size
      event(scan["_id"], "Analysis requested", "#{who} asked for the analysis with #{LLM.menu_name(params[:model])}: " \
                                               "#{todo} routes#{rerun ? ', cached results included' : ''}.", by: current_user)
      JOBS << [:analyze, scan["_id"]]
    end
  end
  redirect to("/scans/#{scan['_id']}")
end

# Analyze one route on its own (again and again, if you like). It waits in the same queue as everything else.
post "/scans/:id/routes/:i/run" do
  scan = find_scan!(params[:id])
  i = Integer(params[:i], exception: false)
  ok = i && (r = (scan["routes"] || [])[i]) && r["chars"] != 0 && !analysis_off_reason && trace_kept?(scan["_id"])
  if ok && JOBS.size < MAX_QUEUE && scan.dig("route_jobs", i.to_s).nil?
    SCANS.update_one({ _id: scan["_id"] },
                     { "$set" => { "route_jobs.#{i}" => "queued", "route_models.#{i}" => LLM.menu_key(params[:model]) },
                       "$unset" => { "route_errors.#{i}" => "" } })
    JOBS << [:route, scan["_id"], i]
  end
  redirect to("/scans/#{scan['_id']}#route-#{i}")
end

# Stop everything this scan has waiting or running: the trace, the analysis, single-route runs.
post "/scans/:id/cancel" do
  scan = find_scan!(params[:id])
  id = scan["_id"]
  waiting = SCANS.update_one({ _id: id, status: "queued" }, { "$set" => { status: "canceled", finished_at: Time.now.utc } }).modified_count +
            SCANS.update_one({ _id: id, status: "analysis_queued" },
                             { "$set" => { status: "traced", analysis_error: "The analysis was canceled." } }).modified_count
  routes = (scan["route_jobs"] || {}).size
  SCANS.update_one({ _id: id }, { "$unset" => { route_jobs: "" } }) if routes.positive?
  running = RUNNING[:id] == id
  set_cancel(id, true) if running # the running job stops at its next check (within a second or so)
  if waiting.positive? || routes.positive? || running
    event(id, "Canceled", "#{who} canceled what was waiting or running on this scan.", send_email: false, by: current_user)
  end
  redirect to(request.referer.to_s.start_with?(request.base_url) ? request.referer : "/scans/#{id}")
end

# Every scan, newest first, 50 per page.
get "/scans" do
  @page = [params[:page].to_i, 1].max
  @total = SCANS.count_documents(visible_scans)
  @scans = SCANS.find(visible_scans).sort(created_at: -1).skip((@page - 1) * 50).limit(50)
                .projection(log: 0, tree: 0, routes: 0, findings: 0, events: 0).to_a
  @pages = [(@total / 50.0).ceil, 1].max
  @title = admin? ? "All scans" : "My scans"
  @wide = true
  erb :scans
end

get "/scans/:id.json" do
  scan = find_scan!(params[:id])
  content_type :json
  JSON.pretty_generate(scan)
end

# The live results panel alone, polled by the scan page every few seconds while the analysis runs.
get "/scans/:id/live" do
  @scan = find_scan!(params[:id])
  headers "X-Scan-Status" => @scan["status"].to_s, "Cache-Control" => "no-store"
  erb :live, layout: false
end

# What the scan page watches while something runs: it reloads itself when this changes (a route finished, a step moved on).
def scan_state(s)
  { "status" => s["status"], "route_jobs" => s["route_jobs"] || {}, "findings" => (s["findings"] || []).size,
    "route_errors" => (s["route_errors"] || {}).keys.sort }.to_json
end

get "/scans/:id/state" do
  s = SCANS.find(visible_scans.merge(_id: params[:id].to_s))
           .projection(status: 1, route_jobs: 1, "findings.route" => 1, route_errors: 1).first or halt(404)
  content_type :json
  cache_control :no_store
  scan_state(s)
end

# What a click in the routes table opens, for route number `i`:
#   part=code      its traced context, the code the LLM reads (kept from the trace on)
#   part=context   its part of the latest LLM call's prompt, with the call's billed tokens and full prompt
#   part=response  its part of that call's answer, with the full answer
get "/scans/:id/route/:i" do
  scan = find_scan!(params[:id])
  i = Integer(params[:i], exception: false)
  r = i && (scan["routes"] || [])[i] or halt(404, "No such route.")
  if params[:part] == "code"
    d = SCAN_ROUTES.find(_id: "#{scan['_id']}:#{i}").first or halt(404, "This scan didn't keep its routes' code.")
    halt erb(:code_part, layout: false, locals: { d: d, r: r })
  end
  f = (scan["findings"] || scan["partial_findings"] || []).find { |x| x["route"] == r["route"] }
  src = f&.dig("llm", "scan") || scan["_id"] # a reused result points at the scan whose LLM call made it
  halt(404, "No such scan.") unless src == scan["_id"] || SCANS.find(visible_scans.merge(_id: src)).first
  call = LLM_CALLS.find(scan_id: src, "routes.route" => r["route"]).sort(at: -1).first or halt(404, "No LLM call was recorded for this route.")
  erb :llm_part, layout: false, locals: { call: call, r: call["routes"].find { |x| x["route"] == r["route"] },
                                          part: params[:part] == "response" ? "response" : "context",
                                          reused: src != scan["_id"] && f["reused_from"] }
end

get "/scans/:id" do
  @scan = find_scan!(params[:id])
  @active = ACTIVE.include?(@scan["status"]) || present?(@scan["route_jobs"])
  @live = %w[analysis_queued analyzing].include?(@scan["status"]) # results stream in; the page polls instead of reloading
  @ahead = @scan["status"] == "queued" ? SCANS.count_documents(status: "queued", created_at: { "$lt" => @scan["created_at"] }) : 0
  @title = repo_name(@scan["repo_url"]).first
  @wide = true
  erb :scan
end

__END__

@@ layout
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title><%= @title ? "#{h @title} · " : '' %>Variablee Code · AI vulnerability detection for large codebases</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><rect width='32' height='32' rx='8' fill='%236d28d9'/><path d='M9 10l7 13 7-13' stroke='white' stroke-width='3.4' fill='none' stroke-linecap='round' stroke-linejoin='round'/></svg>">
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;600&display=swap">
<style>
  :root {
    --bg: #f6f5fb; --surface: #ffffff; --surface-2: #f1f0f7; --fg: #19172b; --muted: #6b6880; --line: #e6e4ef;
    --accent: #7c3aed; --red: #e11d48; --red-bg: #fff1f3; --amber: #d97706; --amber-bg: #fff8eb;
    --green: #059669; --green-bg: #ecfdf5; --shadow: 0 1px 2px rgba(25,23,43,.06), 0 8px 24px rgba(25,23,43,.06);
  }
  @media (prefers-color-scheme: dark) {
    :root {
      --bg: #0f0e17; --surface: #1a1826; --surface-2: #232133; --fg: #f3f2fa; --muted: #a29fb8; --line: #2e2b40;
      --accent: #a78bfa; --red: #fb7185; --red-bg: #2a1520; --amber: #fbbf24; --amber-bg: #2a2112;
      --green: #34d399; --green-bg: #0f2620; --shadow: 0 1px 2px rgba(0,0,0,.3), 0 8px 24px rgba(0,0,0,.25);
    }
  }
  * { box-sizing: border-box; }
  body { margin: 0; background: var(--bg); color: var(--fg); font: 15px/1.55 Inter, -apple-system, system-ui, sans-serif; }
  a { color: var(--accent); text-decoration: none; } a:hover { text-decoration: underline; }
  code, pre, .mono { font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }

  /* ── festive header ── */
  .hero { position: relative; overflow: hidden; color: #fff; padding: 56px 16px 72px;
          background: linear-gradient(120deg, #4c1d95, #7c3aed, #db2777, #f59e0b, #06b6d4, #4c1d95);
          background-size: 400% 400%; animation: shift 22s ease infinite; }
  .hero.compact { padding: 28px 16px 40px; }
  @keyframes shift { 0% { background-position: 0% 50%; } 50% { background-position: 100% 50%; } 100% { background-position: 0% 50%; } }
  .hero::after { content: ""; position: absolute; inset: 0; pointer-events: none;
                 background: radial-gradient(circle at 20% 10%, rgba(255,255,255,.18), transparent 40%),
                             radial-gradient(circle at 85% 90%, rgba(255,255,255,.12), transparent 45%); }
  .confetti { position: absolute; top: -20px; width: 10px; height: 14px; border-radius: 2px; opacity: .85;
              animation: fall linear infinite; pointer-events: none; }
  .confetti.round { border-radius: 50%; width: 9px; height: 9px; }
  @keyframes fall { 0% { transform: translateY(-20px) rotate(0deg); } 100% { transform: translateY(520px) rotate(540deg); } }
  @media (prefers-reduced-motion: reduce) { .hero, .confetti { animation: none; } .confetti { display: none; } }
  .hero-inner { position: relative; z-index: 1; max-width: 1040px; margin: 0 auto; }
  .brand { display: inline-flex; align-items: center; gap: 10px; color: #fff; font-weight: 700; letter-spacing: .02em; }
  .brand:hover { text-decoration: none; opacity: .9; }
  .brand .product { font-weight: 400; opacity: .9; }
  .brand { font-size: 17px; letter-spacing: 0; }
  .nav { display: flex; align-items: center; gap: 22px; margin-left: auto; font-size: 14px; font-weight: 600; line-height: 1.2; }
  .nav a { color: rgba(255,255,255,.88); } .nav a:hover { color: #fff; text-decoration: none; }
  .nav a { white-space: nowrap; }
  /* phones: links on their own full-width row under the logo, wrapping to a second row instead of squeezing */
  /* phones: the six links as a 3x2 grid of equal tiles under the logo; "Contact us" is the white one */
  @media (max-width: 760px) {
    .nav { order: 3; width: 100%; margin-left: 0; display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; align-items: stretch; }
    .nav a { display: flex; align-items: center; justify-content: center; text-align: center; padding: 10px 6px;
             border-radius: 12px; background: rgba(255,255,255,.14); border: 1px solid rgba(255,255,255,.22); }
    .nav a.nav-cta { padding: 10px 6px; border-radius: 12px; background: #fff; border-color: #fff; }
  }
  .login-card .google-btn { display: flex; justify-content: center; width: 100%; margin-top: 0; border: 0; cursor: pointer; font: inherit; font-weight: 700; font-size: 16px; }
  .login-card .google-btn + .google-btn { margin-top: 10px; }
  .login-card .sso { background: #19172b; color: #fff; }
  .muted-in { font-weight: 500; font-size: 12px; opacity: .7; }
  .or { display: flex; align-items: center; gap: 10px; margin: 14px 0 4px; font-size: 12px; opacity: .8; text-transform: uppercase; letter-spacing: .1em; }
  .or::before, .or::after { content: ''; flex: 1; height: 1px; background: rgba(255,255,255,.35); }
.signin-row { display: flex; flex-wrap: wrap; gap: 20px; align-items: stretch; margin-top: 28px; }
.signin-row .login-card { margin: 0; flex: 0 1 440px; }
.badges { flex: 1 1 420px; display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 12px; align-content: center; }
.badge-card { text-align: center; padding: 16px 12px 18px; border-radius: 18px; background: rgba(255,255,255,.12);
              border: 1px solid rgba(255,255,255,.28); backdrop-filter: blur(8px); box-shadow: 0 10px 30px rgba(0,0,0,.12); }
  .badge-card .trophy { width: 72px; height: 72px; display: block; margin: 0 auto 8px;
                        filter: drop-shadow(0 4px 10px rgba(0,0,0,.2)); }
.badge-kicker { font-size: 11px; font-weight: 700; letter-spacing: .1em; text-transform: uppercase; opacity: .85; }
.badge-title { font-size: 19px; font-weight: 800; margin: 3px 0 4px; line-height: 1.15; }
.badge-caption { font-size: 12.5px; line-height: 1.35; opacity: .9; }
@media (max-width: 560px) { .badges { grid-template-columns: 1fr 1fr 1fr; gap: 8px; } .badge-title { font-size: 15px; } .badge-caption { font-size: 11px; } }
.nav .nav-cta { padding: 8px 16px; border-radius: 99px; background: #fff; color: #6d28d9; }
.nav .nav-cta:hover { color: #4c1d95; }
.contact-wrap { max-width: 1040px; margin: 8px auto 40px; padding: 0 16px; scroll-margin-top: 16px; }
.contact { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.25fr); gap: 32px; padding: 28px; }
@media (max-width: 760px) { .contact { grid-template-columns: 1fr; gap: 18px; padding: 20px; } }
.contact .kicker { font-size: 12px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; color: var(--accent); }
.contact h2 { margin: 6px 0 8px; font-size: 24px; }
.contact-text p { margin: 0 0 12px; color: var(--muted); }
.contact-text ul { margin: 0; padding-left: 18px; color: var(--muted); } .contact-text li { margin: 4px 0; }
.contact-form { display: grid; gap: 12px; }
.contact-form .row2 { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
@media (max-width: 560px) { .contact-form .row2 { grid-template-columns: 1fr; } }
.contact-form label { display: grid; gap: 5px; font-size: 13px; font-weight: 600; }
.contact-form .opt { color: var(--muted); font-weight: 500; }
.contact-form input, .contact-form textarea { font: inherit; font-size: 15px; font-weight: 400; padding: 10px 12px; border-radius: 10px;
  border: 1px solid var(--line); background: var(--surface-2); color: var(--fg); width: 100%; }
.contact-form textarea { resize: vertical; min-height: 110px; }
.contact-form ::placeholder { color: var(--muted); opacity: .7; }
.contact-form input:focus, .contact-form textarea:focus { outline: 2px solid var(--accent); outline-offset: 0; border-color: transparent; }
.contact-form button { justify-self: start; padding: 11px 22px; font: inherit; font-weight: 700; border: 0; border-radius: 10px;
  background: var(--accent); color: #fff; cursor: pointer; }
.contact-form .fine-print { margin: 0; font-size: 12px; color: var(--muted); }
.contact-form .hp { position: absolute; left: -10000px; width: 1px; height: 1px; overflow: hidden; }
.contact-ok { padding: 18px; border-radius: 12px; background: var(--green-bg); color: var(--green); }
.contact-err { padding: 10px 14px; border-radius: 10px; background: var(--red-bg); color: var(--red); font-size: 14px; }
.live-head { padding: 16px 20px; }
.live-top { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.live-top .flag-count { color: var(--red); font-weight: 600; }
.live-dot { width: 10px; height: 10px; border-radius: 50%; background: var(--red); animation: blink 1.4s ease-in-out infinite; }
@keyframes blink { 0%, 100% { opacity: 1; } 50% { opacity: .25; } }
.live-bar { height: 6px; border-radius: 99px; background: var(--surface-2); margin-top: 12px; overflow: hidden; }
.live-bar > span { display: block; height: 100%; background: var(--accent); border-radius: 99px; transition: width .6s; }
.pending { color: var(--muted); font-size: 12px; font-weight: 600; }
.pending::before { content: ""; display: inline-block; width: 7px; height: 7px; border-radius: 50%; margin-right: 6px;
                   background: var(--amber); animation: blink 1.4s ease-in-out infinite; }
.fresh { animation: fresh 2.4s ease-out; }
@keyframes fresh { 0% { background-color: rgba(124,58,237,.18); } 100% { background-color: transparent; } }
.card.finding.fresh { animation: fresh-card 2.4s ease-out; }
@keyframes fresh-card { 0% { box-shadow: 0 0 0 3px var(--accent); } 100% { box-shadow: var(--shadow); } }
@media (prefers-reduced-motion: reduce) { .live-dot, .pending::before, .fresh, .card.finding.fresh { animation: none; } }
  .soon-note { margin: 12px 0 0 !important; padding: 10px 12px; border-radius: 10px; background: rgba(25,23,43,.45); font-size: 14px; }
  .legal ul { padding-left: 20px; } .legal li { margin: 4px 0; } .legal .intro { font-size: 16px; }
  .posts { display: grid; gap: 14px; } .post { display: block; color: inherit; }
  .post:hover { text-decoration: none; border-color: var(--accent); }
  .post .meta-line { font-size: 13px; color: var(--muted); } .post h2 { margin: 6px 0 8px; font-size: 21px; }
  .post p { margin: 0 0 10px; color: var(--muted); } .post .more { font-weight: 600; color: var(--accent); }
  .post .kind { display: inline-block; font-size: 11px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; color: var(--accent); }
  .topbar { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
  .me { display: flex; align-items: center; gap: 10px; font-size: 14px; padding: 4px 4px 4px 4px; border-radius: 99px;
        background: rgba(255,255,255,.18); backdrop-filter: blur(6px); }
  .me img, .me .avatar { width: 34px; height: 34px; border-radius: 50%; flex: none; }
  .me .avatar { display: grid; place-items: center; background: rgba(255,255,255,.3); font-weight: 800; }
  .me-text { display: flex; flex-direction: column; line-height: 1.2; color: #fff; min-width: 0; }
  .me-text b { font-size: 14px; } .me-text small { font-size: 12px; opacity: .85; }
  .me form { margin: 0; }
  .me.plain { padding: 0; background: none; backdrop-filter: none; }
  .me .logout { display: inline-block; padding: 8px 16px; font-size: 14px; line-height: 1.2; border: 0; border-radius: 99px; background: #fff; color: #6d28d9;
                font-family: inherit; font-weight: 700; cursor: pointer; }
  .me .logout:hover { text-decoration: none; opacity: .9; }
  .me.off { padding-right: 14px; }
  @media (max-width: 600px) { .me-text small { display: none; } }
  .legal h1 { font-size: 30px; margin: 0 0 4px; } .legal h2 { margin-top: 28px; font-size: 18px; }
  .legal .placeholder { padding: 10px 14px; border-radius: 10px; background: var(--amber-bg); color: var(--amber); font-weight: 600; }
  footer a { color: var(--muted); text-decoration: underline; }
  .foot-links { margin-bottom: 6px; font-weight: 500; }
  .eyebrow { display: inline-block; margin-top: 28px; padding: 5px 12px; font-size: 12px; font-weight: 700;
             letter-spacing: .08em; text-transform: uppercase; text-align: center;
             border-radius: 12px; background: rgba(255,255,255,.14); border: 1px solid rgba(255,255,255,.22); }
  .eyebrow + h1 { margin-top: 14px; }
  .hero p.fine { margin: 10px 0 0; font-size: 13px; opacity: .9; }
  .res-links { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 18px; }
  .res-links a { display: inline-flex; align-items: center; gap: 6px; padding: 7px 14px; border-radius: 10px; font-size: 14px;
                 font-weight: 600; color: #fff; background: rgba(25,23,43,.35); border: 1px solid rgba(255,255,255,.25); }
  .res-links a:hover { text-decoration: none; background: rgba(25,23,43,.5); }
  .res-links .soon { font-size: 11px; opacity: .75; font-weight: 500; }
  .proof { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; }
  .proof .stat span { display: block; margin-top: 4px; }
  .proof-note { font-size: 13px; margin: 10px 0 16px; }
.about-head { margin-top: 44px; }
.showcase { margin-top: 40px; display: grid; gap: 48px; }
.feature { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.35fr); gap: 28px; align-items: center; }
.feature.flip .text { order: 2; }
.feature .kicker, .author .kicker { font-size: 12px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; color: var(--accent); }
.feature h2 { margin: 6px 0 10px; font-size: 24px; line-height: 1.2; }
.feature p { margin: 0; color: var(--muted); }
.shot { display: block; border-radius: 16px; overflow: hidden; box-shadow: 0 12px 40px rgba(25,23,43,.18); border: 1px solid var(--line);
        background: #0f1720; transition: transform .2s; }
.shot:hover { transform: translateY(-3px); }
.shot img { display: block; width: 100%; height: auto; }
.shot.tall img { max-height: 520px; object-fit: cover; object-position: top; }
@media (max-width: 760px) { .feature { grid-template-columns: 1fr; gap: 16px; } .feature.flip .text { order: 0; } }
.author { display: flex; gap: 18px; align-items: center; color: inherit; }
.author:hover { text-decoration: none; border-color: var(--accent); }
.author img { width: 72px; height: 72px; border-radius: 50%; object-fit: cover; flex: none; }
.author b { display: block; font-size: 18px; margin: 2px 0; } .author span { color: var(--muted); font-size: 14px; }
  .sample-result { margin-top: 40px; } .sample-result h2 { margin: 0; }
  .sample-result .section-head { flex-wrap: wrap; } .sample-tag { font-size: 13px; }
  .sample-intro { margin: 6px 0 14px; }
  .slice { margin-top: 12px; } .slice h3 { margin: 0 0 4px; }
  .slice-lines { margin: 10px 0; padding: 12px 14px; border-radius: 10px; background: var(--surface-2); }
  .slice-lines .ln { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 10px; padding: 3px 0; }
  .slice-lines .ln code { word-break: break-all; }
  .slice-lines .l1 { padding-left: 18px; } .slice-lines .l2 { padding-left: 36px; }
  .slice .tag { display: inline-block; padding: 0 8px; border-radius: 99px; font-size: 11px; background: var(--surface); color: var(--muted); }
  .slice .tag.red { background: var(--red-bg); color: var(--red); }
  .login-card { max-width: 440px; margin: 28px 0 0; padding: 28px; border-radius: 20px; background: rgba(255,255,255,.16);
                backdrop-filter: blur(10px); box-shadow: 0 10px 40px rgba(0,0,0,.15); }
  .login-card p { margin: 0 0 18px; opacity: .95; }
  .google-btn { display: inline-flex; align-items: center; gap: 12px; padding: 12px 22px; border-radius: 12px; background: #fff;
                color: #1f1f1f; font-weight: 700; font-size: 16px; box-shadow: 0 6px 20px rgba(0,0,0,.18); transition: transform .15s; }
  .google-btn:hover { text-decoration: none; transform: translateY(-2px); }
  /* the sign-in page (/login): one centered card */
  .login-page { max-width: 480px; margin: 36px auto 24px; }
  .login-page .login-card { max-width: none; margin: 22px 0 0; }
  .login-page .login-card h1 { margin: 0 0 8px; font-size: 26px; line-height: 1.2; }
  .login-back { margin: 18px 0 0; text-align: center; }
  .login-back a { color: #fff; opacity: .9; }
  /* "Please sign in" banner, on the sign-in page after a signed-out visitor opened a page that needs sign-in */
  .signin-required { display: flex; align-items: center; gap: 14px; flex-wrap: wrap; margin: 0; padding: 14px 18px;
                     border-radius: 14px; background: #fff; color: #19172b; box-shadow: 0 10px 30px rgba(0,0,0,.2); }
  .signin-required svg { flex: none; color: #7c3aed; }
  .signin-required p { flex: 1 1 260px; margin: 0; font-size: 15px; line-height: 1.45; }
  .signin-required p b { display: block; font-size: 16px; }
  .signin-required code { padding: 1px 6px; border-radius: 6px; background: #f1eefc; color: #19172b; word-break: break-all; }
  .by-user { white-space: nowrap; }
  .brand .logo { width: 34px; height: 34px; border-radius: 10px; background: rgba(255,255,255,.2); display: grid; place-items: center;
                 backdrop-filter: blur(6px); font-size: 18px; }
  .hero h1 { font-size: clamp(34px, 6vw, 58px); line-height: 1.05; margin: 28px 0 12px; font-weight: 800; letter-spacing: -.02em;
             text-shadow: 0 2px 20px rgba(0,0,0,.18); }
  @media (max-width: 600px) { .hero h1 br { display: none; } }
  .hero h1 .spark { display: inline-block; animation: twinkle 2.4s ease-in-out infinite; }
  @keyframes twinkle { 0%,100% { transform: scale(1) rotate(0); } 50% { transform: scale(1.2) rotate(12deg); } }
  .hero p.lead { font-size: clamp(16px, 2.2vw, 19px); max-width: 640px; margin: 0 0 28px; opacity: .95; }
  .scan-form { display: flex; gap: 8px; flex-wrap: wrap; max-width: 680px; padding: 8px; border-radius: 16px;
               background: rgba(255,255,255,.18); backdrop-filter: blur(10px); box-shadow: 0 10px 40px rgba(0,0,0,.15); }
  .scan-form input { flex: 1 1 280px; min-width: 0; padding: 14px 16px; font: inherit; font-size: 16px; border: 0; border-radius: 10px;
                     background: #fff; color: #19172b; outline: none; }
  .scan-form input:focus { box-shadow: 0 0 0 3px rgba(255,255,255,.6); }
  .scan-form button { padding: 14px 22px; font: inherit; font-size: 16px; font-weight: 700; border: 0; border-radius: 10px; cursor: pointer;
                      color: #fff; background: #19172b; transition: transform .15s; }
  .scan-form button:hover { transform: translateY(-1px); }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 18px; }
  .chip { font-size: 12px; font-weight: 600; padding: 4px 10px; border-radius: 99px; background: rgba(255,255,255,.18); }
  .hero .error { margin: 14px 0 0; padding: 10px 14px; border-radius: 10px; background: rgba(25,23,43,.55); max-width: 680px; }
  .hero .repo-title { font-size: clamp(26px, 4.5vw, 40px); font-weight: 800; margin: 22px 0 4px; word-break: break-word; }
  .hero .repo-title a { color: #fff; }
  .hero .meta { opacity: .9; font-size: 14px; display: flex; flex-wrap: wrap; gap: 6px 14px; align-items: center; }
  .hero .meta a { color: #fff; text-decoration: underline; }

  /* ── stepper ── */
  .steps { display: flex; gap: 6px; margin-top: 22px; flex-wrap: wrap; }
  .step { display: flex; align-items: center; gap: 8px; padding: 6px 12px 6px 6px; border-radius: 99px; font-size: 13px; font-weight: 600;
          background: rgba(255,255,255,.14); color: rgba(255,255,255,.75); }
  .step .dot { width: 22px; height: 22px; border-radius: 50%; display: grid; place-items: center; font-size: 12px; background: rgba(255,255,255,.2); }
  .step.done { color: #fff; } .step.done .dot { background: #fff; color: #7c3aed; }
  .step.now { color: #19172b; background: #fff; } .step.now .dot { background: #7c3aed; color: #fff; animation: pulse 1.2s ease-in-out infinite; }
  @keyframes pulse { 0%,100% { box-shadow: 0 0 0 0 rgba(124,58,237,.5); } 50% { box-shadow: 0 0 0 6px rgba(124,58,237,0); } }
  .bar { height: 6px; border-radius: 99px; background: rgba(255,255,255,.25); margin-top: 14px; max-width: 520px; overflow: hidden; }
  .bar > span { display: block; height: 100%; background: #fff; border-radius: 99px; transition: width .5s; }

  /* ── content ── */
  main { max-width: 1040px; margin: -32px auto 0; padding: 0 16px 72px; position: relative; z-index: 2; }
  /* the scan page and the scans list use the whole window, for their wide tables */
  body.wide main, body.wide .hero-inner { max-width: none; } body.wide main { padding: 0 24px 72px; }
  body.wide .hero { padding-left: 24px; padding-right: 24px; }
  .card { background: var(--surface); border: 1px solid var(--line); border-radius: 16px; box-shadow: var(--shadow); padding: 20px; margin-bottom: 16px; }
  h2 { font-size: 20px; margin: 36px 0 12px; letter-spacing: -.01em; }
  h2 .count { color: var(--muted); font-weight: 500; }
  .muted { color: var(--muted); }
  .stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 8px; }
  .stat { background: var(--surface); border: 1px solid var(--line); border-radius: 16px; box-shadow: var(--shadow); padding: 16px 18px; }
  .stat b { display: block; font-size: 32px; font-weight: 800; line-height: 1.1; }
  .stat span { color: var(--muted); font-size: 13px; font-weight: 500; }
  .stat.red b { color: var(--red); } .stat.amber b { color: var(--amber); } .stat.green b { color: var(--green); }
  .notice { padding: 14px 18px; border-radius: 12px; background: var(--surface-2); border: 1px solid var(--line); margin: 16px 0; }
  .notice.bad { background: var(--red-bg); border-color: transparent; color: var(--red); }
  .notice.good { background: var(--green-bg); border-color: transparent; color: var(--green); font-weight: 600; }

  /* findings */
  .finding { display: grid; grid-template-columns: 64px 1fr; gap: 16px; border-left: 4px solid var(--line); }
  .finding.likely { border-left-color: var(--red); } .finding.possible { border-left-color: var(--amber); }
  .ring { width: 56px; height: 56px; border-radius: 50%; display: grid; place-items: center; font-weight: 800; font-size: 17px; }
  .ring > span { width: 44px; height: 44px; border-radius: 50%; background: var(--surface); display: grid; place-items: center; }
  .finding .route { font-size: 15px; font-weight: 600; word-break: break-all; }
  .finding .handler { color: var(--muted); font-size: 13px; }
  .finding .why { margin: 10px 0 12px; }
  .kv { display: grid; grid-template-columns: max-content 1fr; gap: 6px 14px; font-size: 14px; }
  .kv dt { color: var(--muted); font-weight: 600; } .kv dd { margin: 0; word-break: break-word; }
  .fix { margin-top: 12px; padding: 10px 14px; border-radius: 10px; background: var(--green-bg); color: var(--fg); font-size: 14px; }
  .fix b { color: var(--green); }
  .verdict { display: inline-block; font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: .06em;
             padding: 2px 8px; border-radius: 99px; margin-left: 6px; vertical-align: 2px; }
  .verdict.likely { background: var(--red-bg); color: var(--red); } .verdict.possible { background: var(--amber-bg); color: var(--amber); }
  .verdict.unlikely, .verdict.error { background: var(--surface-2); color: var(--muted); }

  /* tables */
  .table-wrap { overflow-x: auto; }
  table { border-collapse: collapse; width: 100%; font-size: 14px; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--line); vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 12px; text-transform: uppercase; letter-spacing: .05em; }
  tr:last-child td { border-bottom: 0; }
  details > summary { cursor: pointer; font-weight: 600; list-style: none; display: flex; align-items: center; gap: 8px; }
  details > summary::-webkit-details-marker { display: none; }
  details > summary::before { content: "▸"; color: var(--muted); transition: transform .15s; }
  details[open] > summary::before { transform: rotate(90deg); }
  details[open] > summary { margin-bottom: 12px; }
  pre { background: var(--surface-2); border-radius: 10px; padding: 14px; overflow: auto; max-height: 560px; margin: 0; line-height: 1.5; }
  /* token counts in the routes table, and the LLM text they open */
  button.tok { font: 600 13px/1.2 "JetBrains Mono", ui-monospace, monospace; color: var(--accent); background: var(--surface-2);
               border: 1px solid var(--line); border-radius: 8px; padding: 4px 9px; cursor: pointer; white-space: nowrap; }
  button.tok:hover, button.tok[aria-expanded="true"] { background: var(--accent); color: #fff; border-color: var(--accent); }
  button.tok::after { content: " ▾"; font-size: 10px; opacity: .7; } button.tok[aria-expanded="true"]::after { content: " ▴"; }
  tr.llm-row > td { background: var(--bg); padding: 12px; }
  .llm-box { position: sticky; left: 12px; }
  .llm-box pre { white-space: pre-wrap; word-break: break-word; font: 12.5px/1.5 "JetBrains Mono", ui-monospace, monospace; }
  .llm-box .llm-meta { font-size: 13px; color: var(--muted); margin: 0 0 8px; }
  .llm-box details { margin-top: 10px; } .llm-box details > summary { font-size: 13px; }
  .fine-note { font-size: 13px; margin: 10px 0 0; }
  /* routes table: change since the previous scan, single-route runs, cancel buttons */
  .chg { display: inline-block; font-size: 11px; font-weight: 700; padding: 1px 7px; border-radius: 99px; margin-top: 4px; font-family: Inter, sans-serif; }
  .chg-same { background: var(--surface-2); color: var(--muted); } .chg-changed { background: var(--amber-bg); color: var(--amber); }
  .chg-new { background: #eef2ff; color: #4f46e5; }
  .compare-note { font-size: 14px; margin: 0 0 12px; } .compare-note .chg { margin: 0 2px; }
  table.routes td { vertical-align: middle; }
  table.routes th.sortable { cursor: pointer; user-select: none; white-space: nowrap; }
  table.routes th.sortable:hover, table.routes th[aria-sort] { color: var(--fg); }
  table.routes th.sortable::after { content: " ↕"; opacity: .35; }
  table.routes th[aria-sort="ascending"]::after { content: " ▲"; opacity: .8; }
  table.routes th[aria-sort="descending"]::after { content: " ▼"; opacity: .8; }
  form.inline { display: inline; margin: 0; }
  .run-btn, .cancel-btn { font: 600 12.5px/1 Inter, sans-serif; border-radius: 8px; padding: 6px 11px; cursor: pointer; white-space: nowrap;
                          border: 1px solid var(--line); background: var(--surface); color: var(--fg); }
  .run-btn:hover:not([disabled]) { border-color: var(--accent); color: var(--accent); } .run-btn[disabled] { opacity: .5; cursor: default; }
  .model-pick { display: block; width: 215px; margin: 0 0 6px; padding: 5px 8px; font: 500 12.5px/1.2 Inter, sans-serif; border-radius: 8px;
                border: 1px solid var(--line); background: var(--surface); color: var(--fg); text-overflow: ellipsis; cursor: pointer; }
  .model-pick[disabled] { opacity: .5; cursor: default; }
  .cancel-btn { color: var(--red); border-color: #fecdd3; background: var(--red-bg); } .cancel-btn:hover { background: var(--red); color: #fff; }
  .cancel-btn.on-hero { background: rgba(255,255,255,.18); border-color: rgba(255,255,255,.4); color: #fff; }
  .cancel-btn.on-hero:hover { background: #fff; color: var(--red); }
  .act { display: inline-flex; align-items: center; gap: 6px; font-size: 12.5px; font-weight: 600; margin-top: 6px; }
  .act .dot { width: 8px; height: 8px; border-radius: 50%; }
  .act-running { color: var(--green); } .act-running .dot { background: var(--green); animation: actblink 1.2s ease-in-out infinite; }
  .act-pending { color: var(--amber); } .act-pending .dot { background: var(--amber); }
  @keyframes actblink { 50% { opacity: .25; } }
  .err { color: var(--red); font-size: 12px; } a.reused { font-size: 12px; }
  .routes .extra { font-size: 12.5px; line-height: 1.6; } .routes .extra .k { color: var(--muted); display: inline-block; min-width: 40px; }
  /* the scan log: one row per line, long lines wrap, each line's time lined up on the right edge */
  #log { white-space: normal; }
  #log .ln { display: flex; align-items: baseline; gap: 18px; min-height: 1.5em; }
  #log .ln:hover { background: rgba(124,58,237,.06); }
  #log .tx { flex: 1; min-width: 0; white-space: pre-wrap; overflow-wrap: anywhere; }
  #log .ts { flex: none; color: var(--muted); opacity: .75; font-size: .9em; font-variant-numeric: tabular-nums; }
  .routes .extra summary { font: 400 12.5px/1.4 "JetBrains Mono", ui-monospace, monospace; gap: 6px; }
  .routes .extra details[open] > summary { margin-bottom: 4px; color: var(--muted); } .routes .cost { font: 600 13px/1.2 "JetBrains Mono", ui-monospace, monospace; cursor: help; }

  /* status pills and recent scans */
  .pill { display: inline-block; padding: 3px 10px; border-radius: 99px; font-size: 12px; font-weight: 700; background: var(--surface-2); color: var(--muted); }
  .hero .pill { background: rgba(255,255,255,.22); color: #fff; }
  .pill-done { background: var(--green-bg); color: var(--green); } .pill-failed { background: var(--red-bg); color: var(--red); }
  .pill-cloning, .pill-tracing, .pill-analyzing, .pill-queued { background: var(--amber-bg); color: var(--amber); }
  table.scans td { vertical-align: middle; } .summary .top { margin-top: 4px; font-size: 13px; word-break: break-all; }
  .nowrap { white-space: nowrap; }
  .how { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
  .how .card { margin: 0; } .how .num { font-size: 24px; } .how h3 { margin: 6px 0 4px; font-size: 16px; } .how p { margin: 0; color: var(--muted); font-size: 14px; }
  .section-head { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; }
  .section-head a { font-weight: 600; font-size: 14px; }

  /* the "run the analysis" call to action */
  .cta { display: flex; gap: 20px; align-items: center; flex-wrap: wrap; border: 0; color: #fff;
         background: linear-gradient(120deg, #6d28d9, #db2777 60%, #f59e0b); }
  .cta .text { flex: 1 1 320px; } .cta h3 { margin: 0 0 4px; font-size: 20px; } .cta p { margin: 0; opacity: .92; }
  .cta button { padding: 14px 24px; font: inherit; font-size: 16px; font-weight: 800; border: 0; border-radius: 12px; cursor: pointer;
                background: #fff; color: #6d28d9; box-shadow: 0 6px 20px rgba(0,0,0,.18); transition: transform .15s; }
  .cta button:hover { transform: translateY(-2px) scale(1.02); }
  .cta-run { display: flex; flex-direction: column; align-items: stretch; gap: 8px; }
  .cta-model { padding: 7px 10px; font: 600 13px/1.2 Inter, sans-serif; border-radius: 10px; cursor: pointer; color: #fff;
               border: 1px solid rgba(255,255,255,.45); background: rgba(25,23,43,.28); }
  .cta-model option { color: #19172b; background: #fff; }
  .cta-check { display: flex; align-items: center; gap: 7px; max-width: 230px; font-size: 13px; font-weight: 600; line-height: 1.3; cursor: pointer; }
  .cta-check input { width: 15px; height: 15px; margin: 0; flex: none; accent-color: #fff; cursor: pointer; }
  .cta.cta-again { margin-top: 16px; }
  .live-routes .since { color: var(--muted); font-size: 12px; font-weight: 500; }

  /* event timeline */
  .timeline { list-style: none; margin: 0; padding: 0; }
  .timeline li { display: grid; grid-template-columns: 130px 1fr; gap: 12px; padding: 6px 0; border-bottom: 1px dashed var(--line); font-size: 14px; }
  .timeline li:last-child { border-bottom: 0; }
  .pager { display: flex; gap: 12px; justify-content: center; margin-top: 16px; }
  footer { text-align: center; color: var(--muted); font-size: 13px; padding: 0 16px 40px; }
  #boom { position: fixed; inset: 0; pointer-events: none; z-index: 50; }

  /* ── phones: kept last so these win over the desktop rules above ── */
  .google-btn { white-space: nowrap; }
  .slice-lines { overflow-x: auto; }
  @media (max-width: 560px) {
    .login-card { padding: 20px; }
    .login-card .sso .muted-in { display: none; }
    /* trophies: one per row, trophy on the left */
    .badges { grid-template-columns: 1fr; gap: 10px; }
    .badge-card { display: grid; grid-template-columns: 56px 1fr; column-gap: 14px; align-items: center; text-align: left; padding: 12px 16px; }
    .badge-card .trophy { grid-row: 1 / span 3; width: 56px; height: 56px; margin: 0; }
    .badge-title { font-size: 17px; margin: 1px 0 2px; } .badge-caption { font-size: 12.5px; }
    /* stats: 2 x 2 instead of four full-width cards */
    .proof { grid-template-columns: 1fr 1fr; gap: 10px; }
    .stat { padding: 14px; } .stat b { font-size: 26px; } .stat span { font-size: 12.5px; }
    /* slice: code lines scroll sideways instead of breaking mid-word */
    .slice-lines .ln code { word-break: normal; white-space: nowrap; }
    .slice-lines .ln { flex-wrap: nowrap; } .slice-lines .ln .tag { white-space: nowrap; }
    /* finding example: score ring above the text, labels above values */
    .finding { grid-template-columns: 1fr; gap: 10px; }
    .finding .route { word-break: normal; overflow-wrap: anywhere; }
    .kv { grid-template-columns: 1fr; gap: 2px; } .kv dd { margin-bottom: 8px; overflow-wrap: anywhere; }
  }
</style>
</head>
<body<%= ' class="wide"' if @wide %>>
<%= yield %>
<% unless @active %><%= erb :contact, layout: false %><% end %>
<footer>
  <div class="foot-links">
    <a href="<%= LINKS[:whitepaper] %>">White paper</a> · <a href="<%= LINKS[:blog] %>">Blog</a> ·
    <a href="<%= LINKS[:github] %>" <%= new_tab %>>GitHub</a> · <a href="<%= LINKS[:variablee] %>" <%= new_tab %>>variablee.com</a> ·
    <a href="/privacy">Privacy</a> · <a href="/tos">Terms</a> · <a href="#contact">Contact</a>
  </div>
  © <%= Time.now.year %> Variablee · Frontier AI Security Lab. Variablee Code findings are a triage order for expert review, not proof.
</footer>
<% if LIVE_RELOAD %>
<script>
  // Dev only (web/dev): reload this page when the server restarts after a code change.
  (function () {
    var boot = null;
    setInterval(function () {
      fetch("/__live", { cache: "no-store" }).then(function (r) { return r.text(); }).then(function (id) {
        if (boot && id !== boot) location.reload();
        boot = id;
      }).catch(function () {});
    }, 1000);
  })();
</script>
<% end %>
</body>
</html>

@@ confetti
<% colors = %w[#fde68a #fbcfe8 #a5f3fc #ffffff #c4b5fd #fdba74] %>
<% 18.times do |i| %>
  <span class="confetti<%= ' round' if i.odd? %>" style="left:<%= (i * 37 + 11) % 100 %>%;background:<%= colors[i % colors.size] %>;animation-duration:<%= 7 + (i * 5) % 9 %>s;animation-delay:-<%= (i * 3) % 11 %>s"></span>
<% end %>

@@ index
<header class="hero">
  <div class="hero-inner">
    <%= erb :brand, layout: false %>
    <div class="eyebrow">Variablee · Frontier AI Security Lab</div>
    <!-- <h1>Code-aware AI for the vulnerabilities <br>in your largest codebases</h1>
    <p class="lead">Variablee Code is a set of proprietary, code-aware algorithms that map how every route in your application
      executes, through its auth logic and down to the data it touches, then put frontier AI on each path to find the
      vulnerabilities in it. Built for very large enterprise codebases.</p>
    <p>Maintained by an Israeli Frontier AI Security Lab, it is the #1 performer on industry benchmarks in Enterprise AI SAST vulnerability detection.</p> -->
    <form class="scan-form" method="post" action="/scans">
      <input name="repo_url" type="url" required placeholder="https://github.com/owner/repo" value="<%= h DEFAULT_SCAN_URL %>" autofocus aria-label="Repo URL">
      <button type="submit">Start free scan</button>
    </form>
    <p class="fine">Free during research preview · public repos · results in minutes · scan a specific version or commit with a link like github.com/owner/repo/tree/v1.2.3 or github.com/owner/repo/commit/&lt;sha&gt;</p>
    <% if @error %><p class="error"><%= h @error %></p><% end %>
    <div class="chips"><% FRAMEWORKS.each do |f| %><span class="chip"><%= f %></span><% end %></div>
  </div>
</header>
<main>
  <div class="section-head"><h2><%= admin? ? "Recent scans · all users" : "Your recent scans" %></h2><a href="/scans"><%= admin? ? "See all scans →" : "See all your scans →" %></a></div>
  <div class="card"><%= erb :scan_table, layout: false %></div>

  <h2 class="about-head">How Variablee Code works</h2>
  <%= erb :about, layout: false %>
</main>

@@ scan
<% s = @scan; name, host = repo_name(s['repo_url']); routes = s['routes'] || []; findings = s['findings']
   step = step_index(s['status']); progress = s['status'] == 'analyzing' && analysis_progress(s['log'])
   counts = verdict_counts(s); flagged = (findings || []).select { |f| %w[likely possible].include?(f['verdict']) }
   others = (findings || []) - flagged
   by_route = (findings || s['partial_findings'] || []).to_h { |f| [f['route'], f] }
   any_llm = by_route.values.any? { |f| f['llm'] }
   usage = llm_usage(s['_id']); cmp = s['compare']; jobs = s['route_jobs'] || {}; errs = s['route_errors'] || {}
   act = activity(s); can_run = !analysis_off_reason && trace_kept?(s['_id']) && !%w[analysis_queued analyzing].include?(s['status'])
   todo = routes_to_analyze(s).size
   # each route's latest LLM call (here, or in the scan a reused result came from), without the big texts
   srcs = ([s['_id']] + by_route.values.filter_map { |f| f.dig('llm', 'scan') }).uniq
   calls = LLM_CALLS.find(scan_id: { '$in' => srcs })
                    .projection(prompt: 0, response: 0, system: 0, 'routes.context' => 0, 'routes.response' => 0).to_a
   latest = {}
   calls.sort_by { |c| c['at'] || Time.at(0) }.each { |c| (c['routes'] || []).each { |p| latest[[c['scan_id'], p['route']]] = c } }
   own_cost = calls.select { |c| c['scan_id'] == s['_id'] }.sum { |c| call_cost(c) || 0 }
   unpriced = calls.select { |c| c['scan_id'] == s['_id'] && call_cost(c).nil? }.map { |c| c['model'] }.uniq %>
<header class="hero compact">
  <div class="hero-inner">
    <%= erb :brand, layout: false %>
    <div class="repo-title"><a href="<%= h s['repo_url'] %>"><%= h name %></a></div>
    <div class="meta">
      <%= status_pill s['status'] %>
      <span><%= h host %></span>
      <% if present?(s['commit']) %><span>commit <span class="mono"><%= h s['commit'][0, 10] %></span></span><% end %>
      <span><%= when_s s['created_at'] %></span>
      <span>by <%= h user_name(s['requested_by']) %></span>
      <% if s['analysis_requested_by'] %><span>analysis by <%= h user_name(s['analysis_requested_by']) %></span><% end %>
      <% if s['started_at'] %><span>⏱ trace <%= took s %></span><% end %>
      <% if s['analysis_started_at'] %><span>⏱ analysis <%= analysis_took s %></span><% end %>
      <a href="/scans/<%= h s['_id'] %>.json">JSON</a>
      <% if act %><form class="inline" method="post" action="/scans/<%= h s['_id'] %>/cancel"><button class="cancel-btn on-hero" type="submit">Cancel</button></form><% end %>
    </div>
    <% if !%w[failed canceled].include?(s['status']) %>
    <div class="steps">
      <% ["Waiting", "Clone", "Trace", "Analyze", "Done"].each_with_index do |label, i| %>
        <span class="step <%= i < step || step == 4 ? 'done' : (i == step ? 'now' : '') %>">
          <span class="dot"><%= i < step || step == 4 ? '✓' : i + 1 %></span><%= label %>
        </span>
      <% end %>
    </div>
    <% end %>
    <% if @active %>
      <div class="meta" style="margin-top:14px">
        <%= { "queued" => (@ahead.positive? ? "#{@ahead} scan(s) ahead of this one." : "Starting…"),
              "cloning" => "Cloning the repo…", "tracing" => "Tracing routes through filters and handlers…",
              "analysis_queued" => "The analysis starts when the scans ahead of it finish…",
              "analyzing" => (progress ? "Asking #{LLM.menu_name(s['analysis_model'])}: batch #{progress[0]} of #{progress[1]} done…" :
                                         "Asking #{LLM.menu_name(s['analysis_model'])} about each route…") }[s['status']] ||
            "#{act ? act[1] : 'Working'}…" %>
        <span style="opacity:.75"><%= @live ? "Results appear below as each batch is reviewed." :
                                      ACTIVE.include?(s['status']) ? "This page refreshes every 3 seconds." : "Results show here as soon as it's done." %></span>
      </div>
      <% if progress && !@live %><div class="bar"><span style="width:<%= (100.0 * progress[0] / [progress[1], 1].max).round %>%"></span></div><% end %>
    <% end %>
  </div>
</header>
<main>
  <% if s['status'] == 'failed' %>
    <div class="card"><div class="notice bad" style="margin:0"><b>Scan failed:</b> <%= h s['error'] %></div></div>
  <% elsif s['status'] == 'canceled' %>
    <div class="card"><div class="notice" style="margin:0">This scan was canceled before its trace finished. Start it again from the home page.</div></div>
  <% end %>

  <% if routes.any? || s['status'] == 'done' %>
  <div class="stats">
    <div class="stat"><b><%= routes.size %></b><span>routes traced</span></div>
    <% if findings %>
      <div class="stat red"><b><%= counts['likely'].to_i %></b><span>likely BOLA</span></div>
      <div class="stat amber"><b><%= counts['possible'].to_i %></b><span>possible BOLA</span></div>
      <div class="stat green"><b><%= counts['unlikely'].to_i %></b><span>look fine</span></div>
    <% end %>
    <% (s['frameworks'] || {}).each do |fw, n| %><div class="stat"><b><%= n %></b><span><%= h fw %> routes</span></div><% end %>
    <% if usage %>
      <div class="stat"><b><%= num usage['input'] %></b><span>input tokens · <%= num usage['calls'] %> LLM calls</span></div>
      <div class="stat"><b><%= num usage['output'] %></b><span>output tokens</span></div>
      <div class="stat"><b><%= money own_cost %></b><span>LLM cost<%= unpriced.any? ? " · no price for #{h unpriced.join(', ')}" : '' %></span></div>
    <% end %>
  </div>
  <% end %>

  <% if s['status'] == 'traced' %>
    <% if present?(s['analysis_error']) %><div class="notice bad">Last analysis attempt failed: <%= h s['analysis_error'] %></div><% end %>
    <%= erb :analyze_form, layout: false, locals: { s: s, todo: todo, again: false } %>
  <% end %>
  <% (s['warnings'] || []).each do |w| %><div class="notice bad"><b>Incomplete trace:</b> <%= h w %></div><% end %>
  <% if present?(s['analysis_note']) %><div class="notice"><%= h s['analysis_note'] %></div><% end %>
  <% if @live %><div id="live"><%= erb :live, layout: false %></div><% end %>
  <% if s['status'] == 'done' && routes.empty? %>
    <div class="notice">No routes that take input were found. The tracer may not support this framework yet.</div>
  <% end %>

  <% if findings && !@live %>
    <% if flagged.empty? %>
      <div class="notice good">🎉 No likely or possible BOLAs found in <%= findings.size %> routes.</div>
    <% else %>
      <h2>Flagged routes <span class="count">· <%= flagged.size %></span></h2>
      <p class="muted" style="margin-top:-6px">Ranked by <%= h s['model'] %>. Check each one by hand: the trace is static and may miss a check.</p>
      <% flagged.each do |f| %>
      <%= erb :finding_card, layout: false, locals: { f: f } %>
      <% end %>
    <% end %>

    <% if others.any? %>
    <div class="card">
      <details><summary>Routes that look fine <span class="muted">· <%= others.size %></span></summary>
      <div class="table-wrap"><table>
        <tr><th>Score</th><th>Route</th><th>Why</th></tr>
        <% others.each do |f| %>
        <tr><td><span class="verdict <%= h f['verdict'] %>"><%= h f['score'] %></span></td>
            <td class="mono"><%= h f['route'] %></td><td class="muted"><%= h f['reason'] %></td></tr>
        <% end %>
      </table></div></details>
    </div>
    <% end %>
  <% end %>

  <% if s['status'] == 'done' && findings && can_run && routes_with_code(s).any? %>
    <%= erb :analyze_form, layout: false, locals: { s: s, todo: todo, again: true } %>
  <% end %>

  <% if routes.any? %>
  <h2>Trace</h2>
  <div class="card">
    <details open><summary>All traced routes <span class="muted">· <%= routes.size %></span></summary>
    <% if cmp %>
      <p class="compare-note">Compared with <a href="/scans/<%= h cmp['scan'] %>">the previous scan</a> of this repo
        (<%= when_s cmp['at'] %><% if present?(cmp['commit']) %>, commit <span class="mono"><%= h cmp['commit'][0, 10] %></span><% end %>):
        <span class="chg chg-same"><%= cmp['same'] %> identical</span> <span class="chg chg-changed"><%= cmp['changed'] %> changed</span>
        <span class="chg chg-new"><%= cmp['new'] %> new</span><% if cmp['removed'].to_i.positive? %> · <%= cmp['removed'] %> removed<% end %>.
        <% if cmp['reused'].to_i.positive? %><%= cmp['reused'] %> identical routes kept that scan's results instead of asking the LLM again.<% end %></p>
    <% end %>
    <div class="table-wrap"><table class="routes">
      <tr><th>Route</th>
          <th title="The code the LLM reads for this route, from the trace">Context</th>
          <th title="Tokens of this route's code in the LLM prompt (estimated)">Context tokens</th>
          <th title="Tokens of the LLM's answer for this route (estimated)">Response tokens</th>
          <th title="This route's share of its LLM call's cost: its context, its share of the shared prompt, and its share of the answer">Cost</th>
          <th title="Sorted by score">Result</th><th data-nosort></th>
          <th title="LLM time (mm:ss: how long the LLM call that answered for this route took). Click a cell for the handler, its data access and the model. Sorts by LLM time.">Extra data</th></tr>
      <% routes.each_with_index do |r, i| f = by_route[r['route']]; l = f && f['llm']; job = jobs[i.to_s]
           c = f && latest[[f.dig('llm', 'scan') || s['_id'], r['route']]]; rc = c && route_cost(c, r['route']) %>
      <tr id="route-<%= i %>" data-i="<%= i %>">
        <td class="mono"><%= h r['route'] %>
          <% if cmp && r['change'] %><br><span class="chg chg-<%= h r['change'] %>"><%= { 'same' => 'identical', 'changed' => 'changed', 'new' => 'new' }[r['change']] %></span><% end %></td>
        <td data-v="<%= r['chars'] if r['chars'].to_i.positive? %>"><% if r['chars'].to_i.positive? %><button type="button" class="tok" data-part="code" aria-expanded="false"><%= num r['chars'] %> chars</button>
            <% else %><span class="muted">—</span><% end %></td>
        <td data-v="<%= l && l['context_tokens'] %>"><% if l %><button type="button" class="tok" data-part="context" aria-expanded="false"><%= num l['context_tokens'] %></button><% else %><span class="muted">—</span><% end %></td>
        <td data-v="<%= l && l['response_tokens'] %>"><% if l %><button type="button" class="tok" data-part="response" aria-expanded="false"><%= num l['response_tokens'] %></button><% else %><span class="muted">—</span><% end %></td>
        <td class="nowrap" data-v="<%= rc && rc['total'].round(8) %>"><% if rc %>
            <span class="cost<%= ' muted' if f['reused_from'] %>" title="<%= h [
              "#{num rc['context_tokens']} context + #{num rc['shared_tokens']} shared prompt tokens#{rc['cached_tokens'].positive? ? " (#{num rc['cached_tokens']} cached)" : ''} at #{per_million rc['price']['input']}/M = #{money rc['input_cost']}",
              "#{num rc['output_tokens']} response tokens#{rc['reasoning_tokens'] ? " (#{num rc['reasoning_tokens']} hidden reasoning)" : ''} at #{per_million rc['price']['output']}/M = #{money rc['output_cost']}",
              (rc['call_routes'] > 1 ? "Its share of an LLM call of #{rc['call_routes']} routes." : nil),
              (f['reused_from'] ? 'Spent by the previous scan: this scan reused the result for free.' : nil)].compact.join("\n") %>"><%= money rc['total'] %></span>
          <% elsif c %><span class="muted" title="No price for <%= h c['model'] %> in the price list">no price</span>
          <% else %><span class="muted">—</span><% end %></td>
        <td class="nowrap" data-v="<%= f && !job ? f['score'] : '' %>">
          <% if job == 'running' %><% started = (s['route_started'] || {})[i.to_s] %><span class="pending">Asking the LLM…
            <span <% if started %>data-since="<%= started.utc.iso8601 %>"<% end %>><%= duration(started, nil) %></span></span>
            <br><span class="muted" style="font-size:12px"><%= h LLM.menu_name((s['route_models'] || {})[i.to_s]) %> · can take up to a minute · see the log below</span>
          <% elsif job %><span class="pending">Waiting in the queue…</span>
          <% elsif f %><span class="verdict <%= h f['verdict'] %>" style="margin-left:0"><%= h f['verdict'] %> · <%= h f['score'] || '-' %></span>
            <% if f['reused_from'] %><br><a class="muted reused" href="/scans/<%= h f['reused_from'] %>" title="Identical code: this result comes from the previous scan">reused</a><% end %>
          <% else %><span class="muted">—</span><% end %>
          <% if errs[i.to_s] %><br><span class="err" title="<%= h errs[i.to_s] %>">failed: <%= h errs[i.to_s][0, 40] %></span><% end %>
        </td>
        <td><% if can_run && r['chars'] != 0 %>
          <form class="inline" method="post" action="/scans/<%= h s['_id'] %>/routes/<%= i %>/run">
            <% picked = LLM.menu_key((s['route_models'] || {})[i.to_s]) %>
            <select class="model-pick" name="model" data-i="<%= i %>" aria-label="Model to run <%= h r['route'] %> on" <%= 'disabled' if job %>>
              <% LLM.menu.each do |key, text| %><option value="<%= h key %>"<%= ' selected' if key == picked %>><%= h text %></option><% end %>
            </select>
            <button class="run-btn" type="submit" <%= 'disabled' if job %>><%= f ? 'Run again' : 'Run' %></button></form>
        <% end %></td>
        <td class="extra" data-v="<%= c && c['seconds'] %>">
          <details><summary><%= c && c['seconds'] ? mmss(c['seconds']) : '—' %></summary>
            <div><span class="k">handler</span> <%= h r['handler'] %><br><span class="muted"><%= h r['framework'] %><% if r['input'].any? %> · <%= h r['input'].join(', ') %><% end %>
              · <%= r['methods'] %> methods, <%= r['files'] %> files</span></div>
            <% if r['model_calls'].any? %><div><span class="k">data access</span><br><span class="mono"><% r['model_calls'].each do |m| %><%= h m %><br><% end %></span></div><% end %>
            <div><span class="k">model</span> <% if c %><span class="mono"><%= h c['model'] %></span><% else %><span class="muted">not analyzed yet</span><% end %></div>
            <% if c && c['seconds'] %><div><span class="k">LLM</span> <span class="mono"><%= mmss(c['seconds']) %></span>
              <span class="muted">(the whole call<%= c['routes'].to_a.size > 1 ? " of #{c['routes'].size} routes" : '' %>)</span></div><% end %>
            <% if f && f['analyzed_at'] %><div><span class="k">at</span> <%= when_s f['analyzed_at'] %></div><% end %>
          </details></td>
      </tr>
      <tr class="llm-row" hidden><td colspan="8"><div class="llm-box"></div></td></tr>
      <% end %>
    </table></div>
    <p class="muted fine-note">Click a count to see the text. <b>Context</b> is the code the LLM reads for the route, kept from the trace.
      <% if any_llm %>Token counts per route are estimates: the LLM bills each call (up to <%= ANALYZE_BATCH %> routes) as a whole, so each
      route gets its share by length; each call's exact billed tokens show when you open one.<% end %>
      <% if can_run %><b>Run</b> asks the model picked above it about that one route. The <b>decision model</b> gives a score only, with no evidence or fix.<% end %></p>
    </details>
  </div>
  <% end %>

  <% if present?(s['tree']) %>
  <div class="card"><details><summary>Call trees <span class="muted">· filters first, then the handler</span></summary>
    <pre><%= h s['tree'] %></pre></details></div>
  <% end %>

  <% if present?(s['events']) %>
  <div class="card"><details open><summary>What happened <span class="muted">· <%= s['events'].size %> events</span></summary>
    <ul class="timeline">
      <% s['events'].each do |e| %><li><span class="muted"><%= when_s e['at'] %></span><span><%= h e['text'] %><% if e['by'] %> <span class="muted">by <%= h e['by']['name'] %> (<%= h e['by']['email'] %>)</span><% end %></span></li><% end %>
    </ul></details></div>
  <% end %>

  <div class="card"><details <%= 'open' if @active || s['status'] == 'failed' %>><summary>Log</summary>
    <pre id="log"><%= log_html(s['log']) %></pre></details></div>
</main>
<% if @live %>
<script>
  // While the analysis runs: refresh the live panel every 3 seconds, highlight what's new, and reload the
  // whole page once the analysis is over (to show the final, ranked results).
  (function () {
    var url = "/scans/<%= h s['_id'] %>/live";
    function tick() { // how long each route under review has been waiting for its answer
      document.querySelectorAll("#live [data-since]").forEach(function (e) {
        var s = Math.max(0, Math.round((Date.now() - Date.parse(e.getAttribute("data-since"))) / 1000));
        e.textContent = s < 60 ? s + "s" : Math.floor(s / 60) + "m " + (s % 60) + "s";
      });
    }
    setInterval(tick, 1000);
    setInterval(function () {
      fetch(url, { cache: "no-store", credentials: "same-origin" }).then(function (r) {
        var st = r.headers.get("X-Scan-Status");
        if (!r.ok || (st !== "analyzing" && st !== "analysis_queued")) { location.reload(); return null; }
        return r.text();
      }).then(function (html) {
        var box = document.getElementById("live");
        if (html == null || !box) return;
        var seen = {};
        box.querySelectorAll("[data-k]").forEach(function (e) { seen[e.getAttribute("data-k")] = 1; });
        box.innerHTML = html;
        box.querySelectorAll("[data-k]").forEach(function (e) { if (!seen[e.getAttribute("data-k")]) e.classList.add("fresh"); });
        tick();
      }).catch(function () {});
    }, 3000);
  })();
</script>
<% end %>
<% if @active && !@live %>
<script>
  // While something runs, keep the page current. (A <meta refresh> can't: after "Run" the URL ends in #route-N, and
  // a refresh to the same URL with a #fragment only jumps to the anchor, it doesn't reload.)
  //  - a trace or analysis step waiting or running: reload every 3 seconds, as its log and progress change;
  //  - only single routes running: check the scan's state every 2 seconds and reload as soon as it changes,
  //    so the result shows the moment it's in, and open rows aren't closed by reloads in between.
  (function () {
    var whole = <%= ACTIVE.include?(s['status']) ? 'true' : 'false' %>, shown = <%= scan_state(s) %>;
    var url = "/scans/<%= h s['_id'] %>/state";
    if (whole) { setTimeout(function () { location.reload(); }, 3000); return; }
    setInterval(function () {
      fetch(url, { cache: "no-store", credentials: "same-origin" }).then(function (r) { return r.ok ? r.json() : null; })
        .then(function (now) { if (now && JSON.stringify(now) !== JSON.stringify(shown)) location.reload(); })
        .catch(function () {});
    }, 2000);
    setInterval(function () { // elapsed time of running routes, ticking between checks
      document.querySelectorAll("[data-since]").forEach(function (e) {
        var s = Math.max(0, Math.round((Date.now() - Date.parse(e.getAttribute("data-since"))) / 1000));
        e.textContent = s < 60 ? s + "s" : Math.floor(s / 60) + "m " + (s % 60) + "s";
      });
    }, 1000);
  })();
</script>
<% end %>
<script>
  // Routes table: click a column header to sort by it, again to reverse. Number columns sort by their data-v value
  // and start with the largest; text columns by their first line, A to Z. Empty cells always go last. Each route
  // keeps its detail row under it, and the order survives the page's own reloads (sessionStorage, per scan).
  (function () {
    var table = document.querySelector("table.routes");
    if (!table) return;
    var store = "routes-sort-<%= h s['_id'] %>", heads = Array.prototype.slice.call(table.rows[0].cells);
    var numeric = function (col) { return !!table.querySelector("tr[data-i] > td:nth-child(" + (col + 1) + ")[data-v]"); };
    function value(tr, col) {
      var td = tr.cells[col], v = td.getAttribute("data-v");
      if (v !== null) return v === "" ? null : Number(v);
      v = (td.innerText.split("\n")[0] || "").trim();
      return v === "" || v === "—" ? null : v.toLowerCase();
    }
    function sortBy(col, dir) {
      var rows = Array.prototype.slice.call(table.querySelectorAll("tr[data-i]"));
      rows.sort(function (a, b) {
        var x = value(a, col), y = value(b, col);
        if (x === null || y === null) return x === y ? a.dataset.i - b.dataset.i : x === null ? 1 : -1;
        var c = x < y ? -1 : x > y ? 1 : 0;
        return (dir === "asc" ? c : -c) || a.dataset.i - b.dataset.i;
      });
      var body = rows[0].parentNode;
      rows.forEach(function (tr) { var detail = tr.nextElementSibling; body.appendChild(tr); body.appendChild(detail); });
      heads.forEach(function (th) { th.removeAttribute("aria-sort"); });
      heads[col].setAttribute("aria-sort", dir === "asc" ? "ascending" : "descending");
      table.dataset.col = col; table.dataset.dir = dir;
      try { sessionStorage.setItem(store, col + ":" + dir); } catch (e) {}
    }
    heads.forEach(function (th, col) {
      if (th.hasAttribute("data-nosort")) return;
      th.classList.add("sortable");
      th.tabIndex = 0;
      var go = function () {
        var again = table.dataset.col == col;
        sortBy(col, again ? (table.dataset.dir === "asc" ? "desc" : "asc") : (numeric(col) ? "desc" : "asc"));
      };
      th.addEventListener("click", go);
      th.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(); } });
    });
    try { var saved = (sessionStorage.getItem(store) || "").split(":"); if (saved[1] && heads[+saved[0]]) sortBy(+saved[0], saved[1]); } catch (e) {}
  })();

  // Routes table: a model picked but not run yet survives the page's own reloads (sessionStorage, per scan). Running
  // the route forgets it: from then on the server remembers the model it ran on.
  (function () {
    var key = function (p) { return "route-model-<%= h s['_id'] %>-" + p.dataset.i; };
    document.querySelectorAll("select.model-pick").forEach(function (p) {
      try {
        var v = sessionStorage.getItem(key(p));
        if (v && p.querySelector('option[value="' + v + '"]')) p.value = v;
      } catch (e) {}
      p.addEventListener("change", function () { try { sessionStorage.setItem(key(p), p.value); } catch (e) {} });
      p.form.addEventListener("submit", function () { try { sessionStorage.removeItem(key(p)); } catch (e) {} });
    });
  })();

  // Routes table: a click on a token count opens the text under the row (fetched once), a second click closes it.
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest("button.tok");
    if (!b) return;
    var tr = b.closest("tr"), row = tr.nextElementSibling, box = row.querySelector(".llm-box"), part = b.getAttribute("data-part");
    var open = !row.hidden && row.getAttribute("data-part") === part;
    tr.querySelectorAll("button.tok").forEach(function (x) { x.setAttribute("aria-expanded", "false"); });
    if (open) { row.hidden = true; return; }
    row.hidden = false; row.setAttribute("data-part", part); b.setAttribute("aria-expanded", "true");
    // the table may scroll sideways: keep the text as wide as the visible part, not the whole table
    box.style.width = (tr.closest(".table-wrap").clientWidth - 24) + "px";
    var cache = row.cache || (row.cache = {});
    if (cache[part]) { box.innerHTML = cache[part]; return; }
    box.innerHTML = '<span class="muted">Loading…</span>';
    var url = "/scans/<%= h s['_id'] %>/route/" + tr.getAttribute("data-i") + "?part=" + part;
    fetch(url, { credentials: "same-origin" }).then(function (r) { return r.text().then(function (t) { return [r.ok, t]; }); })
      .then(function (res) {
        var html = res[0] ? res[1] : '<span class="muted">' + res[1].replace(/&/g, "&amp;").replace(/</g, "&lt;") + "</span>";
        if (res[0]) cache[part] = html;
        if (row.getAttribute("data-part") === part) box.innerHTML = html;
      }).catch(function () { box.innerHTML = '<span class="muted">Could not load it. Try again.</span>'; });
  });
</script>
<script>
  // Keep the log scrolled to the end while the scan runs; throw confetti when a scan you watched finishes.
  (function () {
    var key = "watching-<%= h s['_id'] %>", log = document.getElementById("log");
    <% if @active %>
      if (log) log.scrollTop = log.scrollHeight;
      try { sessionStorage.setItem(key, "1"); } catch (e) {}
    <% elsif s['status'] == 'done' %>
      var watched = false;
      try { watched = sessionStorage.getItem(key) === "1"; sessionStorage.removeItem(key); } catch (e) {}
      if (!watched || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
      var c = document.createElement("canvas"); c.id = "boom"; document.body.appendChild(c);
      var ctx = c.getContext("2d"), W = c.width = innerWidth, H = c.height = innerHeight;
      var colors = ["#7c3aed", "#db2777", "#f59e0b", "#06b6d4", "#10b981", "#fde68a"], bits = [];
      for (var i = 0; i < 160; i++) bits.push({ x: W / 2, y: H / 3, vx: (Math.random() - .5) * 16, vy: Math.random() * -14 - 4,
        r: Math.random() * 6 + 4, a: Math.random() * 6, va: (Math.random() - .5) * .3, c: colors[i % colors.length] });
      var t0 = performance.now();
      (function frame(t) {
        ctx.clearRect(0, 0, W, H);
        bits.forEach(function (b) { b.vy += .35; b.vx *= .99; b.x += b.vx; b.y += b.vy; b.a += b.va;
          ctx.save(); ctx.translate(b.x, b.y); ctx.rotate(b.a); ctx.fillStyle = b.c; ctx.fillRect(-b.r / 2, -b.r / 4, b.r, b.r / 2); ctx.restore(); });
        if (t - t0 < 3500) requestAnimationFrame(frame); else c.remove();
      })(t0);
    <% end %>
  })();
</script>

@@ scans
<header class="hero compact">
  <div class="hero-inner">
    <%= erb :brand, layout: false %>
    <div class="repo-title"><%= admin? ? "All scans" : "My scans" %></div>
    <div class="meta">
      <span><%= @total %> <%= @total == 1 ? "scan" : "scans" %></span>
      <% if admin? && AUTH_ON %><span class="pill">Admin view · every user's scans</span><% end %>
      <a href="/">Start a new scan</a>
    </div>
  </div>
</header>
<main>
  <div class="card"><%= erb :scan_table, layout: false %></div>
  <% if @pages > 1 %>
  <div class="pager">
    <% if @page > 1 %><a href="/scans?page=<%= @page - 1 %>">← Newer</a><% end %>
    <span class="muted">Page <%= @page %> of <%= @pages %></span>
    <% if @page < @pages %><a href="/scans?page=<%= @page + 1 %>">Older →</a><% end %>
  </div>
  <% end %>
</main>

@@ brand
<div class="topbar">
  <a class="brand" href="/"><span class="logo"><svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true"><path d="M5 6l7 13 7-13" stroke="#fff" stroke-width="2.8" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg></span><span>Variablee <span class="product">Code</span></span></a>
  <nav class="nav" aria-label="Main">
    <a href="<%= LINKS[:whitepaper] %>">White paper</a>
    <a href="<%= LINKS[:blog] %>">Blog</a>
    <a href="<%= LINKS[:github] %>" <%= new_tab %>>GitHub</a>
    <a href="/privacy">Privacy</a>
    <a href="/tos">Terms</a>
    <a class="nav-cta" href="#contact">Contact us</a>
  </nav>
  <% if current_user %>
  <div class="me">
    <% if current_user['picture'] %><img src="<%= h current_user['picture'] %>" alt="" referrerpolicy="no-referrer">
    <% else %><span class="avatar"><%= h current_user['name'].to_s[0].to_s.upcase %></span><% end %>
    <span class="me-text"><b><%= h current_user['name'] %></b><small><%= h current_user['email'] %></small></span>
    <form method="post" action="/logout"><button type="submit" class="logout">Sign out</button></form>
  </div>
  <% elsif !AUTH_ON %>
  <div class="me off" title="Set GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET, then restart, to require Google sign-in">
    <span class="avatar">?</span><span class="me-text"><b>Not signed in</b><small>Google sign-in is off</small></span>
  </div>
  <% elsif request.path_info != "/login" %>
  <div class="me plain"><a class="logout" href="/login">Sign in</a></div>
  <% end %>
</div>

@@ scan_table
<% if @scans.empty? %>
  <p class="muted" style="margin:0">No scans yet. Paste a repo URL above to run your first one, free. 🚀</p>
<% else %>
<div class="table-wrap"><table class="scans">
  <tr><th>Repo</th><% if admin? %><th>By</th><% end %><th>Status</th><th>Results</th><th>Started</th><th>Took</th></tr>
  <% @scans.each do |s| name, host = repo_name(s['repo_url']); v = s['verdicts']; n = s['route_count']; link = "/scans/#{h s['_id']}" %>
  <tr>
    <td><a href="<%= link %>"><b><%= h name %></b></a><br><span class="muted"><%= h host %></span></td>
    <% if admin? %><td class="by-user"><%= h user_name(s['requested_by']) %><% if s['requested_by'] %><br><span class="muted"><%= h s['requested_by']['email'] %></span><% end %></td><% end %>
    <td><%= status_pill s['status'] %>
      <% if (act = activity(s)) %>
        <div class="act act-<%= act[0] %>"><span class="dot"></span><%= act[0] == :running ? 'Active' : 'Pending' %><% if act[1] != STATUS_LABEL[s['status']] %> · <%= h act[1] %><% end %></div>
        <div><form class="inline" method="post" action="/scans/<%= h s['_id'] %>/cancel"><button class="cancel-btn" type="submit" style="margin-top:6px">Cancel</button></form></div>
      <% end %></td>
    <td class="summary">
      <% if v %>
        <span class="verdict likely"><%= v['likely'].to_i %> likely</span>
        <span class="verdict possible"><%= v['possible'].to_i %> possible</span>
        <span class="verdict unlikely"><%= v['unlikely'].to_i %> fine</span>
        <% if n %><span class="muted">of <%= n %> routes</span><% end %>
        <% if (t = s['top_finding']) %><div class="top">Top: <code><%= h t['route'] %></code> <span class="muted">(score <%= h t['score'] %>)</span></div>
        <% elsif v['likely'].to_i + v['possible'].to_i == 0 %><div class="top">🎉 Nothing flagged</div><% end %>
      <% elsif s['status'] == 'traced' %>
        <%= n %> routes traced · <a href="<%= link %>">Run the analysis →</a>
      <% elsif s['status'] == 'done' %>
        <%= n || 'Some' %> routes traced <span class="muted">· no LLM analysis</span>
      <% elsif s['status'] == 'failed' %>
        <span class="muted"><%= h s['error'].to_s[0, 90] %></span>
      <% elsif s['status'] == 'canceled' %>
        <span class="muted">Canceled before the trace finished</span>
      <% else %>
        <span class="muted"><%= n ? "#{n} routes traced, analyzing…" : 'In progress…' %></span>
      <% end %>
    </td>
    <td class="muted nowrap"><%= when_s s['created_at'] %></td>
    <td class="muted nowrap"><%= took s %><% if s['analysis_started_at'] %> + <%= analysis_took s %><% end %></td>
  </tr>
  <% end %>
</table></div>
<% end %>

@@ login
<header class="hero">
  <div class="hero-inner">
    <%= erb :brand, layout: false %>
    <div class="login-page">
    <% if @login_required %>
    <div class="signin-required" role="alert">
      <svg width="22" height="22" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
      <p><b>Please sign in to continue.</b>
        <% if @login_required.empty? %>Your session has ended. Sign in below and try again.
        <% elsif @login_required == "/go/github" %>The GitHub link is for signed-in users. Sign in below and we'll take you straight there.
        <% else %><% link = @login_required.start_with?("/go/") && EXTERNAL_LINKS[@login_required.delete_prefix("/go/")] %>
        <code><%= h link ? link.sub(%r{\Ahttps?://}, "") : @login_required %></code> is for signed-in users. Sign in below and we'll take you straight there.<% end %></p>
    </div>
    <% end %>
    <div class="login-card">
      <h1>Sign in to Variablee Code</h1>
      <p>Sign in to run scans and to read the white paper, the blog, our Privacy Policy and Terms, and the source on GitHub.</p>
      <%= erb :sign_in_buttons, layout: false %>
    </div>
    <p class="login-back"><a href="/">← Back to the home page</a></p>
    </div>
  </div>
</header>

@@ sign_in_buttons
<a class="google-btn" href="/auth/google">
  <svg width="20" height="20" viewBox="0 0 48 48" aria-hidden="true"><path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.2 7.9 3l5.7-5.7C34 6.1 29.3 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.4-.4-3.5z"/><path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.8 1.2 7.9 3l5.7-5.7C34 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/><path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-8l-6.5 5C9.5 39.6 16.2 44 24 44z"/><path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.2-2.2 4.2-4.1 5.6l6.2 5.2C37 39.2 44 34 44 24c0-1.3-.1-2.4-.4-3.5z"/></svg>
  Sign in with Google
</a>
<br/>
<button type="button" class="google-btn" data-soon="Microsoft">
  <svg width="18" height="18" viewBox="0 0 23 23" aria-hidden="true"><path fill="#f25022" d="M1 1h10v10H1z"/><path fill="#7fba00" d="M12 1h10v10H12z"/><path fill="#00a4ef" d="M1 12h10v10H1z"/><path fill="#ffb900" d="M12 12h10v10H12z"/></svg>
  Sign in with Microsoft
</button>
<div class="or"><span>or</span></div>
<button type="button" class="google-btn sso" data-soon="SSO">
  <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>
  Sign in with SSO <span class="muted-in">SAML · OIDC</span>
</button>
<p class="soon-note" role="status" hidden></p>
<% if @error %><p class="error" style="margin:16px 0 0"><%= h @error %></p><% end %>
<script>
  document.querySelectorAll("[data-soon]").forEach(function (b) {
    b.addEventListener("click", function () {
      var n = document.querySelector(".soon-note");
      n.textContent = "Sign-in with " + b.dataset.soon + " is coming soon. Use Google for now, or contact us at variablee.com to set up your organization.";
      n.hidden = false;
    });
  });
</script>

@@ landing
<header class="hero">
  <div class="hero-inner">
    <%= erb :brand, layout: false %>
    <div class="hero-top">
    <div class="hero-text">
    <div class="eyebrow">Next-Gen Code-aware Vulnerability Detection<br/> for Very Large Codebases</div>
    <h1>AI SAST for The Enterprise<br></h1>
    <p class="lead">A swarm of AI agents with proprietary code-aware algorithms that map how every route in your application executes through its auth logic and down to the data it touches, and surface provable
      vulnerabilities.</p>
      <p class=lead>Built for very large enterprise codebases by an Israeli Frontier AI Security Lab, Variablee Code is the #1 performer on industry benchmarks in Enterprise AI SAST vulnerability detection.</p>
    </div>
    <%= erb :finding_notice, layout: false %>
    </div>
    <div class="signin-row">
    <div class="login-card">
      <p><b>Try It On Your Repo.</b> Sign in to run your first scan in minutes.</p>
      <%= erb :sign_in_buttons, layout: false %>
    </div>
    <%= erb :badges, layout: false %>
    </div>
  </div>
</header>
<main>
  <%= erb :about, layout: false %>
</main>

@@ legal
<header class="hero compact">
  <div class="hero-inner"><%= erb :brand, layout: false %><div class="repo-title"><%= h @legal[:title] %></div>
    <div class="meta"><span>Last updated <%= LEGAL_UPDATED %></span></div></div>
</header>
<main>
  <div class="card legal">
    <p class="intro"><%= h @legal[:intro] %></p>
    <% @legal[:sections].each do |heading, body| %>
      <h2><%= h heading %></h2>
      <% if body.is_a?(Array) %><ul><% body.each do |item| %><li><%= h item %></li><% end %></ul>
      <% else %><p><%= h body %></p><% end %>
    <% end %>
  </div>
</main>

@@ blog
<header class="hero compact">
  <div class="hero-inner"><%= erb :brand, layout: false %><div class="repo-title">Research &amp; Blog</div>
    <div class="meta"><span>Research from Variablee, the frontier AI security lab behind Variablee Code</span></div></div>
</header>
<main>
  <div class="posts">
    <% POSTS.each do |p| %>
    <a class="card post" href="<%= h p[:url] %>"<%= ' target="_blank" rel="noopener"' if p[:external] %>>
      <span class="kind"><%= h p[:kind] %></span>
      <h2><%= h p[:title] %></h2>
      <div class="meta-line"><%= h p[:by] %> · <%= h p[:date] %></div>
      <p style="margin-top:10px"><%= h p[:summary] %></p>
      <span class="more"><%= p[:kind] == "White paper" ? "Read the white paper →" : "Read the post →" %></span>
    </a>
    <% end %>
  </div>
</main>


@@ about
  <div class="proof">
    <div class="stat red"><b>96% recall</b><span>of known BOLAs caught</span></div>
    <div class="stat green"><b>97% precision rate</b><span>1/28 false positives rate on industry benchmarks</span></div>
    <div class="stat"><b>4</b><span>real-world apps with published BOLAs, from CVEs to OWASP targets</span></div>
    <div class="stat"><b>9</b><span>frameworks across Ruby, Python and JavaScript / TypeScript</span></div>
  </div>
  <p class="muted proof-note">Benchmark: OWASP RailsGoat, OWASP crAPI, dvws-node and aegra (CVE-2026-44504).
    <a href="<%= LINKS[:github] %>#benchmarks-and-up-to-date-test-results" <%= new_tab %>>See the full results →</a></p>

  <div class="how">
    <div class="card"><div class="num">🧩</div><h3>1. Parse</h3><p>Indexes every method and class across Ruby, Python and JS / TS, and finds every route in Rails, Django, FastAPI, Express, NestJS and more.</p></div>
    <div class="card"><div class="num">✂️</div><h3>2. Slice</h3><p>Follows each route through its auth filters, middleware and guards into the handler and the calls that read or write data, and packs that path into its own context slice.</p></div>
    <div class="card"><div class="num">🧠</div><h3>3. Reason</h3>
      <p><% if @analysis_off %>Off on this server: <%= h @analysis_off %>.<% else %>A frontier model reviews each slice on its own: is the requested object tied to the current user? Every flag comes with evidence and a fix.<% end %></p></div>
  </div>

  <div class="card slice">
    <h3>One route, one slice</h3>
    <p class="muted">Only the code that runs for this request goes to the model, in the order it runs:</p>
<div class="slice-lines">
      <div class="ln l0"><code>GET /orders/:id → OrdersController#show</code><span class="tag">route</span></div>
      <div class="ln l1"><code>ApplicationController#authenticate_user!</code><span class="tag">auth filter</span></div>
      <div class="ln l1"><code>OrdersController#show</code><span class="tag">handler</span></div>
      <div class="ln l2"><code>Order.find(params[:id])</code><span class="tag red">data access, not scoped to current_user</span></div>
    </div>
    <p class="muted" style="margin-bottom:0">Because each slice is small and self-contained, the codebase's size doesn't limit the review: every route gets the model's full attention.</p>
  </div>

  <div class="sample-result">
    <div class="section-head"><h2>What a finding looks like</h2><span class="muted sample-tag">Example from the OWASP crAPI benchmark</span></div>
    <p class="muted sample-intro">Every flagged route comes with a score, the object at risk, the exact data-access call, the checks
      that did run, file-and-line evidence, and a concrete fix.</p>
    <div class="card finding likely">
      <div class="ring" style="background:conic-gradient(var(--red) 342.0deg, var(--surface-2) 0)">
        <span style="color:var(--red)">95</span>
      </div>
      <div>
        <div class="route mono">GET /workshop/api/mechanic/<wbr>mechanic_report<span class="verdict likely">likely</span></div>
        <div class="handler">GetReportView#get · django</div>
        <p class="why">Fetches a ServiceRequest by an ID supplied in the query without verifying that it belongs to the requester, enabling access to others’ reports.</p>
        <dl class="kv">
          <dt>Object</dt><dd>query.report_id -&gt; ServiceRequest</dd>
          <dt>Data access</dt><dd class="mono">ServiceRequest.objects<wbr>.filter(id=report_id)<wbr>.first()</dd>
          <dt>Auth checks</dt><dd>jwt_auth_required (authentication only), no ownership check</dd>
          <dt>Evidence</dt><dd class="mono">views.py:214-244; jwt.py:32-90</dd>
        </dl>
        <div class="fix"><b>Fix:</b> Authorize access by checking the ServiceRequest belongs to the authenticated mechanic/user before returning it.</div>
      </div>
    </div>
  </div>

<section class="showcase">
  <div class="feature">
    <div class="text">
      <div class="kicker">The bug class</div>
      <h2>One ID swap away from someone else's data</h2>
      <p>A signed-in user changes an ID in the URL and gets another customer's invoice, order or account. Nothing crashes and
         no pattern matches: the bug is a permission check that isn't there. That's BOLA / IDOR, the #1 risk in the OWASP API
         Security Top 10.</p>
    </div>
    <a class="shot" href="/img/blog/bolaimg1.svg" target="_blank"><img src="/img/blog/bolaimg1.svg" width="960" height="510" loading="lazy"
       alt="Diagram: a caller-controlled invoice ID flows from the request through the controller and an ID-only lookup to the response, with no object-level permission check"></a>
  </div>

  <div class="feature flip">
    <div class="text">
      <div class="kicker">Our method</div>
      <h2>One route at a time</h2>
      <p>We inventory every route, collect the shared middleware and the handler code that governs the object ID, and review
         access for that route alone. Then the next route, until the whole inventory is covered.</p>
    </div>
    <a class="shot" href="/img/blog/bola2.png" target="_blank"><img src="/img/blog/bola2.png" width="960" height="530" loading="lazy"
       alt="Three steps: inventory routes, collect route context (shared middleware, handler and calls), review access and flag a possible BOLA"></a>
  </div>

  <div class="feature">
    <div class="text">
      <div class="kicker">Under the hood</div>
      <h2>A real context slice</h2>
      <p>This is the actual trace for one route: the handler, every call it makes with its file and lines, and the source of
         each filter on the way. That slice, and nothing else, is what the model reviews, so a large codebase never
         crowds out the code that matters.</p>
    </div>
    <a class="shot tall" href="/img/blog/example_from_trace.png" target="_blank"><img src="/img/blog/example_from_trace.png" width="1212" height="1532" loading="lazy"
       alt="JSON trace of GET /admin/users/:id: its handler, the calls it makes with file and line ranges, and the source of its before filter"></a>
  </div>

  <div class="feature flip">
    <div class="text">
      <div class="kicker">What you get</div>
      <h2>Findings you can triage</h2>
      <p>Each candidate names the auth it passed, the check that's missing, nearby checks that hint at intent, and a concrete
         next step to confirm it, so your team spends time on real issues.</p>
    </div>
    <a class="shot" href="/img/blog/bola3.png" target="_blank"><img src="/img/blog/bola3.png" width="1920" height="1299" loading="lazy"
       alt="Illustrative scan output: three candidate BOLA findings, each with shared auth, the missing or unclear check, a nearby check, and a next step"></a>
  </div>

  <a class="card author" href="<%= LINKS[:blog_post] %>" <%= new_tab %>>
    <img src="/img/blog/tux1.jpeg" width="800" height="800" loading="lazy" alt="Sella Rafaeli">
    <div>
      <div class="kicker">From the lab</div>
      <b>AI-native SAST for IDOR / BOLA</b>
      <span>The research behind Variablee Code, by Sella Rafaeli · Read the post →</span>
    </div>
  </a>
</section>

@@ badges
<% badges = [
     ["Accurate", "96% recall", "96% of documented BOLAs caught in industry benchmark apps, <3% false positives"]     ,
     ["Fast", "Seconds to map", "42 RailsGoat routes traced in 3 seconds; AI review in about 2 minutes"],
     ["Polyglot", "Python, Ruby, NodeJS", "Expected in 2027: PHP, Java"],
   ] %>
<div class="badges">
  <% badges.each_with_index do |(kicker, title, caption), i| %>
  <div class="badge-card">
    <img class="trophy" src="/img/cyber-trophy.svg" width="128" height="128" alt="">
    <div class="badge-kicker"><%= kicker %></div>
    <div class="badge-title"><%= title %></div>
    <div class="badge-caption"><%= caption %></div>
  </div>
  <% end %>
</div>

@@ finding_notice
<%# Example finding notification for the homepage hero. Compact in the hero; "Show details" opens it full-size in an overlay.
    Mirrors the standalone design in web/designs/finding_notification.html. %>
<style>
  .hero-top { display: grid; grid-template-columns: minmax(0, 1fr) 410px; gap: 40px; align-items: start; }
  .hero-top .lead { max-width: 600px; }
  @media (max-width: 900px) { .hero-top { grid-template-columns: 1fr; gap: 0; } .fn-slot { max-width: 520px; margin-bottom: 4px; } }

  .fn { --fn-accent-bg: #f3edff; --fn-amber: #b45309;
        --fn-add: #e8f8ef; --fn-add-fg: #0b6b45; --fn-del: #fdecee; --fn-del-fg: #a3123a; --fn-code: #faf9fd; --fn-term: #17151f;
        color: var(--fg); font-size: 15px; line-height: 1.55; text-align: left; }
  @media (prefers-color-scheme: dark) {
    .fn { --fn-accent-bg: #251d3d; --fn-amber: #fbbf24;
          --fn-add: #10291f; --fn-add-fg: #6ee7b7; --fn-del: #2d1520; --fn-del-fg: #fda4af; --fn-code: #14131e; --fn-term: #0c0b12; }
  }
  .fn-slot { margin-top: 28px; }
  .fn-label { display: flex; align-items: center; gap: 8px; margin: 0 0 8px 2px; font-size: 11px; font-weight: 700; letter-spacing: .1em;
              text-transform: uppercase; color: rgba(255,255,255,.85); }
  .fn-label::before { content: ""; width: 7px; height: 7px; border-radius: 50%; background: #6ee7b7; box-shadow: 0 0 0 3px rgba(110,231,183,.25); }
  .fn-restore { padding: 8px 14px; border-radius: 99px; border: 1px solid rgba(255,255,255,.35); background: rgba(255,255,255,.14);
                color: #fff; font: inherit; font-size: 13px; font-weight: 600; cursor: pointer; }
  .fn-restore[hidden] { display: none; }

  .fn-card { position: relative; width: 100%; background: var(--surface); border: 1px solid var(--line); border-radius: 16px; overflow: hidden;
             box-shadow: 0 2px 4px rgba(25,23,43,.08), 0 18px 48px rgba(25,23,43,.28); }
  .fn-card[hidden] { display: none; }
  .fn-card code, .fn-card .fn-mono { font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; font-variant-ligatures: none; }
  .fn-card button { font: inherit; cursor: pointer; }
  .fn-card :focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

  .fn-close { position: absolute; top: 12px; right: 12px; width: 30px; height: 30px; border-radius: 8px; border: 0; background: transparent;
              color: var(--muted); display: grid; place-items: center; }
  .fn-close:hover { background: var(--surface-2); color: var(--fg); }
  .fn-head { padding: 18px 20px 0; }
  .fn-from { display: flex; align-items: center; gap: 8px; font-size: 12px; color: var(--muted); padding-right: 36px; }
  .fn-from b { color: var(--fg); font-weight: 600; }
  .fn-logo { display: grid; place-items: center; width: 18px; height: 18px; border-radius: 5px; background: linear-gradient(135deg, #7c3aed, #db2777); flex: none; }
  .fn-title { margin: 12px 0 5px; font-size: 17px; line-height: 1.35; font-weight: 650; letter-spacing: -.005em; text-wrap: balance; }
  .fn-lede { margin: 0; color: var(--muted); font-size: 13.5px; line-height: 1.5; }
  .fn-facts { display: flex; flex-wrap: wrap; gap: 6px 20px; margin: 14px 0 0; }
  .fn-facts dt { font-size: 10.5px; font-weight: 600; letter-spacing: .06em; text-transform: uppercase; color: var(--muted); }
  .fn-facts dd { margin: 2px 0 0; font-size: 13px; font-weight: 600; white-space: nowrap; }
  .fn-tag { display: inline-flex; align-items: center; gap: 5px; padding: 1px 8px; border-radius: 99px; font-size: 12px; font-weight: 600; }
  .fn-tag::before { content: ""; width: 6px; height: 6px; border-radius: 50%; background: currentColor; }
  .fn-tag.amber { background: var(--amber-bg); color: var(--fn-amber); }
  .fn-tag.ready { background: var(--fn-accent-bg); color: var(--accent); }
  .fn-routes { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 12px; }
  .fn-route { padding: 2px 8px; border-radius: 6px; background: var(--surface-2); border: 1px solid var(--line); font-size: 11.5px !important; }
  .fn-route b { color: var(--accent); font-weight: 600; }

  .fn-toggle { display: flex; align-items: center; justify-content: space-between; gap: 10px; width: calc(100% - 40px); margin: 14px 20px 0;
               padding: 9px 12px; border-radius: 10px; border: 1px solid var(--line); background: var(--surface); color: var(--fg); text-align: left; }
  .fn-toggle:hover { background: var(--surface-2); }
  .fn-toggle .t1 { font-weight: 600; font-size: 13.5px; }
  .fn-toggle .t2 { display: block; font-size: 12px; color: var(--muted); }
  .fn-toggle .chev { flex: none; color: var(--muted); transition: transform .2s; }
  .fn-toggle[aria-expanded="true"] .chev { transform: rotate(180deg); }
  .fn-toggle[aria-expanded="true"] { border-bottom-left-radius: 0; border-bottom-right-radius: 0; background: var(--surface-2); }

  .fn-details { margin: 0 20px; border: 1px solid var(--line); border-top: 0; border-radius: 0 0 10px 10px; padding: 0 16px; }
  .fn-details[hidden] { display: none; }
  .fn-sec { padding: 16px 0; border-top: 1px solid var(--line); }
  .fn-sec:first-child { border-top: 0; }
  .fn-h { margin: 0 0 8px; font-size: 11.5px; font-weight: 700; letter-spacing: .07em; text-transform: uppercase; color: var(--muted); }
  .fn-sec p { margin: 0 0 10px; font-size: 14px; } .fn-sec p:last-child { margin-bottom: 0; }
  .fn-sec p code, .fn-sec li code { padding: 1px 5px; border-radius: 5px; background: var(--surface-2); border: 1px solid var(--line); font-size: 12px; }
  .fn-muted { color: var(--muted); }

  .fn-compare { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 12px; }
  .fn-pane { border: 1px solid var(--line); border-radius: 10px; padding: 10px 12px; background: var(--fn-code); min-width: 0; }
  .fn-pane-h { font-size: 12px; font-weight: 600; margin-bottom: 6px; color: var(--muted); }
  .fn-pane.ok .i { color: var(--green); font-weight: 700; } .fn-pane.bad .i { color: var(--fn-amber); font-weight: 700; }
  .fn-pane .fn-mono { display: block; font-size: 12px; line-height: 1.7; color: var(--muted); white-space: pre; overflow-x: auto; }
  .fn-pane mark { background: var(--green-bg); color: var(--green); border-radius: 4px; padding: 0 3px; }
  .fn-pane .gap { color: var(--fn-amber); background: var(--amber-bg); border-radius: 4px; padding: 0 3px; font-style: italic; }
  .fn-tally { margin-top: 10px; font-size: 13px !important; color: var(--muted); } .fn-tally strong { color: var(--fg); }

  .fn-diff { border: 1px solid var(--line); border-radius: 10px; overflow: hidden; background: var(--fn-code); }
  .fn-diff-h { display: flex; justify-content: space-between; gap: 10px; padding: 7px 12px; border-bottom: 1px solid var(--line); background: var(--surface-2); font-size: 12.5px; }
  .fn-diff-h .a { color: var(--green); } .fn-diff-h .d { color: var(--red); }
  .fn-card pre.fn-code { margin: 0; padding: 8px 0; max-height: none; border-radius: 0; background: none; overflow-x: auto; font-size: 12px; line-height: 1.65; }
  .fn-ln { display: block; padding: 0 12px 0 0; white-space: pre; min-width: max-content; }
  .fn-ln::before { content: attr(data-s); display: inline-block; width: 24px; text-align: center; color: var(--muted); opacity: .7; }
  .fn-ln.add { background: var(--fn-add); color: var(--fn-add-fg); } .fn-ln.add::before { color: var(--fn-add-fg); opacity: 1; }
  .fn-ln.del { background: var(--fn-del); color: var(--fn-del-fg); } .fn-ln.del::before { color: var(--fn-del-fg); opacity: 1; }
  .fn-ln.hunk { color: var(--accent); opacity: .85; padding-top: 4px; padding-bottom: 4px; }
  .fn-diff-more { padding: 7px 12px; border-top: 1px solid var(--line); font-size: 12.5px; color: var(--muted); }
  .fn-notes { display: grid; gap: 4px; margin: 12px 0 0; padding: 0; list-style: none; font-size: 13px; color: var(--muted); }
  .fn-notes li::before { content: "✓  "; color: var(--green); font-weight: 700; }

  .fn-poc-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; }
  .fn-poc-row p { flex: 1 1 240px; margin: 0 !important; }
  .fn-btn-2 { display: inline-flex; align-items: center; gap: 8px; border: 1px solid var(--line); border-radius: 10px; padding: 7px 13px;
              background: var(--surface); color: var(--fg); font-weight: 600; font-size: 13px; }
  .fn-btn-2:hover { background: var(--surface-2); } .fn-btn-2[disabled] { cursor: default; color: var(--muted); }
  .fn-card pre.fn-term { margin: 12px 0 0; padding: 11px 13px; max-height: none; border-radius: 10px; background: var(--fn-term); color: #d9d6e8;
                         font-size: 12px; line-height: 1.75; overflow-x: auto; white-space: pre; }
  .fn-term[hidden] { display: none; }
  .fn-term .dim { color: #8a86a3; } .fn-term .out { color: #c4b5fd; } .fn-term .in { color: #fbbf24; } .fn-term .ok { color: #6ee7b7; }
  .fn-term span { display: block; animation: fn-show .2s both; }
  .fn-result { display: none; margin-top: 10px; padding: 9px 12px; border-radius: 10px; background: var(--amber-bg); color: var(--fn-amber); font-size: 13px; font-weight: 600; }
  .fn-result.show { display: block; } .fn-result span { font-weight: 400; color: var(--fg); opacity: .8; }

  .fn-foot { display: flex; align-items: center; justify-content: space-between; gap: 10px 14px; flex-wrap: wrap;
             padding: 12px 20px 14px; margin-top: 16px; border-top: 1px solid var(--line); background: var(--surface-2); }
  .fn-note { font-size: 12px; color: var(--muted); flex: 1 1 160px; }
  .fn-actions { display: flex; align-items: center; gap: 6px; margin-left: auto; }
  .fn-later { border: 0; background: none; color: var(--muted); font-weight: 600; font-size: 13.5px; padding: 8px; border-radius: 8px; }
  .fn-later:hover { color: var(--fg); }
  .fn-approve { display: inline-flex; align-items: center; gap: 8px; border: 0; border-radius: 10px; padding: 9px 16px; font-weight: 600; font-size: 13.5px;
                color: #fff; background: #7c3aed; box-shadow: 0 1px 2px rgba(25,23,43,.12); }
  .fn-approve:hover { background: #6d28d9; } .fn-approve[disabled] { cursor: default; opacity: .85; }
  .fn-spin { width: 13px; height: 13px; border-radius: 50%; border: 2px solid rgba(127,127,127,.35); border-top-color: currentColor; animation: fn-rot .7s linear infinite; }
  .fn-done { display: none; align-items: center; gap: 10px; padding: 13px 20px; margin-top: 16px; background: var(--green-bg); color: var(--green);
             border-top: 1px solid var(--line); font-size: 13.5px; font-weight: 600; }
  .fn-done a { color: inherit; text-decoration: underline; text-underline-offset: 2px; }
  .fn-card.approved .fn-done { display: flex; } .fn-card.approved .fn-foot { display: none; }

  /* Full-size overlay used by "Show details". */
  .fn-scrim { position: fixed; inset: 0; z-index: 1000; display: flex; align-items: flex-start; justify-content: center; padding: 48px 16px;
              overflow-y: auto; background: rgba(25,23,43,.42); backdrop-filter: blur(2px); -webkit-backdrop-filter: blur(2px); animation: fn-fade .2s ease-out; }
  @media (prefers-color-scheme: dark) { .fn-scrim { background: rgba(5,4,12,.66); } }
  .fn-scrim[hidden] { display: none; }
  .fn-scrim .fn-card { max-width: 640px; animation: fn-rise .28s cubic-bezier(.2,.8,.2,1); }
  .fn-scrim .fn-head { padding: 22px 24px 0; } .fn-scrim .fn-title { font-size: 19px; } .fn-scrim .fn-lede { font-size: 14.5px; }
  .fn-scrim .fn-toggle { width: calc(100% - 48px); margin: 16px 24px 0; } .fn-scrim .fn-details { margin: 0 24px; padding: 0 18px; }
  .fn-scrim .fn-foot { padding: 14px 24px 16px; } .fn-scrim .fn-done { padding: 14px 24px; }
  @media (max-width: 560px) {
    .fn-scrim { padding: 16px; } .fn-compare { grid-template-columns: 1fr; }
    .fn-scrim .fn-head { padding: 18px 18px 0; } .fn-scrim .fn-toggle { width: calc(100% - 36px); margin: 14px 18px 0; }
    .fn-scrim .fn-details { margin: 0 18px; padding: 0 14px; } .fn-scrim .fn-foot { padding: 12px 18px 14px; }
    .fn-card pre.fn-code, .fn-card pre.fn-term, .fn-pane .fn-mono { font-size: 11px; }
  }
  @keyframes fn-fade { from { opacity: 0; } }
  @keyframes fn-rise { from { opacity: 0; transform: translateY(12px) scale(.99); } }
  @keyframes fn-show { from { opacity: 0; } }
  @keyframes fn-rot { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: reduce) { .fn-scrim, .fn-scrim .fn-card, .fn-term span { animation: none; } }
</style>

<div class="fn fn-slot" id="fn-slot">
  <div class="fn-label" id="fn-label">Example finding notification</div>
  <button type="button" class="fn-restore" id="fn-restore" hidden>Show example notification</button>
  <article class="fn-card" id="fn-card" aria-labelledby="fn-title">
    <button type="button" class="fn-close" id="fn-close" aria-label="Close">
      <svg viewBox="0 0 24 24" width="17" height="17" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
    </button>
    <div class="fn-head">
      <div class="fn-from">
        <span class="fn-logo"><svg viewBox="0 0 24 24" width="11" height="11" aria-hidden="true"><path d="M5 6l7 13 7-13" stroke="#fff" stroke-width="3" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg></span>
        <span><b>Daily scan</b> · acme/agent-api · Nov 11</span>
      </div>
      <div class="fn-title" id="fn-title">Ownership check missing on 3 thread routes</div>
      <p class="fn-lede">These routes let a signed-in user start a run on a thread that belongs to someone else. We've drafted a fix that uses the same check as your other thread routes.</p>
      <dl class="fn-facts">
        <div><dt>Type</dt><dd>BOLA</dd></div>
        <div><dt>Severity</dt><dd><span class="fn-tag amber">High</span></dd></div>
        <div><dt>Confidence</dt><dd>95%</dd></div>
        <div><dt>Fix</dt><dd><span class="fn-tag ready">Ready for review</span></dd></div>
      </dl>
      <div class="fn-routes">
        <span class="fn-route fn-mono"><b>POST</b> /threads/{thread_id}/runs</span>
        <span class="fn-route fn-mono"><b>POST</b> /threads/{thread_id}/runs/stream</span>
        <span class="fn-route fn-mono"><b>POST</b> /threads/{thread_id}/runs/wait</span>
      </div>
    </div>

    <button type="button" class="fn-toggle" id="fn-toggle" aria-expanded="false" aria-controls="fn-details">
      <span><span class="t1" id="fn-toggle-label">Show details</span><span class="t2">Explanation, code diff, proof of concept</span></span>
      <svg class="chev" viewBox="0 0 24 24" width="17" height="17" aria-hidden="true"><path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="2" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>
    </button>

    <div class="fn-details" id="fn-details" hidden>
      <div class="fn-sec">
        <div class="fn-h">What's happening</div>
        <p>Each route reads <code>thread_id</code> from the URL, loads that thread, and starts a run on it. The caller must be signed in, but the route doesn't check that the thread belongs to them.</p>
        <p class="fn-muted">So a run can read and add to another user's thread history if the caller knows or guesses its ID.</p>
      </div>
      <div class="fn-sec">
        <div class="fn-h">What's missing</div>
        <p>Your other <code>/threads/{thread_id}</code> routes filter by owner. These three load the thread by ID alone.</p>
        <div class="fn-compare">
          <div class="fn-pane ok"><div class="fn-pane-h"><span class="i">✓</span> GET /threads/{thread_id}</div><span class="fn-mono">select(ThreadORM).where(
  ThreadORM.thread_id == thread_id,
  <mark>ThreadORM.user_id == user.identity</mark>
)</span></div>
          <div class="fn-pane bad"><div class="fn-pane-h"><span class="i">!</span> POST /threads/{thread_id}/runs</div><span class="fn-mono">session.get(ThreadORM, thread_id)

<span class="gap">no owner filter</span></span></div>
        </div>
        <p class="fn-tally"><strong>12 of 15</strong> thread routes check ownership. These 3 don't.</p>
      </div>
      <div class="fn-sec">
        <div class="fn-h">Proposed fix</div>
        <div class="fn-diff">
          <div class="fn-diff-h"><span class="fn-mono">api/runs.py</span><span class="fn-mono"><span class="a">+14</span> <span class="d">−9</span></span></div>
<pre class="fn-code fn-mono"><span class="fn-ln hunk" data-s=" ">@@ helper, shared by all three routes @@</span><span class="fn-ln add" data-s="+">async def get_thread_for_user(session, thread_id, user):</span><span class="fn-ln add" data-s="+">    thread = await session.scalar(</span><span class="fn-ln add" data-s="+">        select(ThreadORM).where(</span><span class="fn-ln add" data-s="+">            ThreadORM.thread_id == thread_id,</span><span class="fn-ln add" data-s="+">            ThreadORM.user_id == user.identity,</span><span class="fn-ln add" data-s="+">        )</span><span class="fn-ln add" data-s="+">    )</span><span class="fn-ln add" data-s="+">    if not thread:</span><span class="fn-ln add" data-s="+">        raise HTTPException(404, "Thread not found")</span><span class="fn-ln add" data-s="+">    return thread</span><span class="fn-ln" data-s=" "> </span><span class="fn-ln hunk" data-s=" ">@@ @router.post("/threads/{thread_id}/runs") @@</span><span class="fn-ln" data-s=" ">async def create_run(thread_id, body, user):</span><span class="fn-ln del" data-s="−">    thread = await session.get(ThreadORM, thread_id)</span><span class="fn-ln del" data-s="−">    if not thread:</span><span class="fn-ln del" data-s="−">        raise HTTPException(404, "Thread not found")</span><span class="fn-ln add" data-s="+">    thread = await get_thread_for_user(session, thread_id, user)</span><span class="fn-ln" data-s=" ">    return await start_run(session, thread, body, user)</span></pre>
          <div class="fn-diff-more">Same one-line change in <code>/runs/stream</code> and <code>/runs/wait</code>.</div>
        </div>
        <ul class="fn-notes">
          <li>Same owner filter your other 12 thread routes use.</li>
          <li>Returns 404 rather than 403, so thread IDs can't be probed.</li>
          <li>Includes a test: another user's request to each route gets 404.</li>
        </ul>
      </div>
      <div class="fn-sec">
        <div class="fn-h">Proof of concept</div>
        <div class="fn-poc-row">
          <p class="fn-muted">Run it against <code>staging</code> with two test accounts. User B tries to start a run on user A's thread. Nothing touches production.</p>
          <button type="button" class="fn-btn-2" id="fn-poc"><svg viewBox="0 0 24 24" width="13" height="13" aria-hidden="true"><path d="M7 5l12 7-12 7z" fill="currentColor"/></svg><span>Run proof of concept</span></button>
        </div>
        <pre class="fn-term fn-mono" id="fn-term" hidden></pre>
        <div class="fn-result" id="fn-result" role="status" aria-live="polite">Confirmed on staging. <span>User B started a run on user A's thread (200 instead of 404).</span></div>
      </div>
    </div>

    <div class="fn-foot">
      <span class="fn-note">Opens a pull request for your review. Nothing merges automatically.</span>
      <div class="fn-actions">
        <button type="button" class="fn-later" id="fn-later">Later</button>
        <button type="button" class="fn-approve" id="fn-approve">Approve &amp; open PR</button>
      </div>
    </div>
    <div class="fn-done" role="status" aria-live="polite">
      <svg viewBox="0 0 24 24" width="17" height="17" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5" stroke="currentColor" stroke-width="2.6" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>
      <span>Pull request <a href="#" onclick="return false">#482</a> is open for review.</span>
    </div>
  </article>
</div>

<script>
(function () {
  var $ = function (id) { return document.getElementById(id); };
  var slot = $("fn-slot"), card = $("fn-card"), toggle = $("fn-toggle"), details = $("fn-details");
  // The overlay lives on <body> so it sits above everything, outside the hero's stacking context.
  var scrim = document.createElement("div");
  scrim.className = "fn fn-scrim"; scrim.hidden = true;
  scrim.setAttribute("role", "dialog"); scrim.setAttribute("aria-modal", "true"); scrim.setAttribute("aria-labelledby", "fn-title");
  document.body.appendChild(scrim);

  function expand() {
    slot.style.minHeight = slot.offsetHeight + "px";   // keep the hero from jumping while the card is away
    scrim.appendChild(card); scrim.hidden = false;
    details.hidden = false; toggle.setAttribute("aria-expanded", "true"); $("fn-toggle-label").textContent = "Hide details";
    document.documentElement.style.overflow = "hidden";
    $("fn-close").focus();
  }
  function collapse() {
    slot.appendChild(card); scrim.hidden = true; slot.style.minHeight = "";
    details.hidden = true; toggle.setAttribute("aria-expanded", "false"); $("fn-toggle-label").textContent = "Show details";
    document.documentElement.style.overflow = "";
    toggle.focus();
  }
  function dismiss() { card.hidden = true; $("fn-label").hidden = true; $("fn-restore").hidden = false; }
  function close() { if (!scrim.hidden) collapse(); else dismiss(); }

  toggle.addEventListener("click", function () { scrim.hidden ? expand() : collapse(); });
  $("fn-close").addEventListener("click", close);
  $("fn-later").addEventListener("click", close);
  $("fn-restore").addEventListener("click", function () { card.hidden = false; $("fn-label").hidden = false; this.hidden = true; });
  scrim.addEventListener("click", function (e) { if (e.target === scrim) collapse(); });
  document.addEventListener("keydown", function (e) { if (e.key === "Escape" && !scrim.hidden) collapse(); });

  $("fn-approve").addEventListener("click", function () {
    var b = this; b.disabled = true;
    b.innerHTML = '<span class="fn-spin" aria-hidden="true"></span><span>Opening PR…</span>';
    setTimeout(function () { card.classList.add("approved"); }, 1000);
  });

  // Simulated proof-of-concept run.
  var POC = [
    ["dim", "$ variablee poc --env staging --finding BOLA-0142"],
    ["dim", "  signed in as test-user-a, test-user-b"],
    ["out", "→ POST /threads   as test-user-a"],
    ["in",  "← 200  thread_id=thr_7c41e9"],
    ["out", "→ POST /threads/thr_7c41e9/runs   as test-user-b"],
    ["in",  "← 200  run_id=run_19ab02   (expected 404)"],
    ["out", "→ GET  /threads/thr_7c41e9/runs/run_19ab02   as test-user-a"],
    ["in",  "← 200  status=running  started_by=test-user-b"],
    ["ok",  "✓ reproduced in 1.8s"]
  ];
  var PLAY = '<svg viewBox="0 0 24 24" width="13" height="13" aria-hidden="true"><path d="M7 5l12 7-12 7z" fill="currentColor"/></svg>';
  $("fn-poc").addEventListener("click", function () {
    var b = this, term = $("fn-term");
    b.disabled = true; b.innerHTML = '<span class="fn-spin" aria-hidden="true"></span><span>Running…</span>';
    term.hidden = false; term.textContent = ""; $("fn-result").classList.remove("show");
    POC.forEach(function (row, i) {
      setTimeout(function () {
        var s = document.createElement("span"); s.className = row[0]; s.textContent = row[1]; term.appendChild(s);
        if (i === POC.length - 1) { $("fn-result").classList.add("show"); b.disabled = false; b.innerHTML = PLAY + "<span>Run again</span>"; }
      }, 250 + i * 260);
    });
  });
})();
</script>

@@ contact
<% c = session.delete(:contact) || {}; v = c["values"] || {}
   v = { "name" => current_user&.dig("name"), "email" => current_user&.dig("email") }.compact.merge(v) %>
<section id="contact" class="contact-wrap">
  <div class="contact card">
    <div class="contact-text">
      <div class="kicker">Contact us</div>
      <h2>Talk to our team</h2>
      <p>Want to run Variablee Code on your organization's codebase, plan a pilot, or ask about our research?
         Send us a note and we'll get back to you.</p>
      <ul>
        <li>Pilots on large enterprise codebases</li>
        <li>Private repositories and SSO</li>
        <li>Research collaborations</li>
      </ul>
    </div>
    <form class="contact-form" method="post" action="/contact">
      <% if c["sent"] %>
        <div class="contact-ok" role="status"><b>Thanks, your message is on its way.</b> We'll reply to you by email.</div>
      <% else %>
        <% if c["error"] %><div class="contact-err" role="alert"><%= h c["error"] %></div><% end %>
        <input type="hidden" name="back" value="<%= h request.fullpath %>">
        <div class="hp" aria-hidden="true"><label>Website <input name="website" tabindex="-1" autocomplete="off"></label></div>
        <div class="row2">
          <label>Name<input name="name" required maxlength="100" autocomplete="name" placeholder="Jane Smith" value="<%= h v['name'] %>"></label>
          <label>Work email<input name="email" type="email" required maxlength="200" autocomplete="email" placeholder="jane@company.com" value="<%= h v['email'] %>"></label>
        </div>
        <label><span>Company <span class="opt">(optional)</span></span><input name="company" maxlength="150" autocomplete="organization" placeholder="Acme Inc." value="<%= h v['company'] %>"></label>
        <label>Message<textarea name="message" required minlength="10" maxlength="5000" rows="4" placeholder="Tell us about your codebase, team size, and what you'd like to explore."><%= h v['message'] %></textarea></label>
        <button type="submit">Send message</button>
        <p class="fine-print">We use what you send only to reply to you. See our <a href="/privacy">Privacy Policy</a>.</p>
      <% end %>
    </form>
  </div>
</section>

@@ finding_card
<div class="card finding <%= h f['verdict'] %>" data-k="card|<%= h f['route'] %>">
  <div class="ring" style="background:conic-gradient(<%= score_color(f['score']) %> <%= f['score'].to_i * 3.6 %>deg, var(--surface-2) 0)">
    <span style="color:<%= score_color(f['score']) %>"><%= h f['score'] %></span>
  </div>
  <div>
    <div class="route mono"><%= h f['route'] %><span class="verdict <%= h f['verdict'] %>"><%= h f['verdict'] %></span></div>
    <div class="handler"><%= h f['handler'] %><% if present?(f['framework']) %> · <%= h f['framework'] %><% end %></div>
    <p class="why"><%= h f['reason'] %></p>
    <dl class="kv">
      <% if present?(f['object']) %><dt>Object</dt><dd><%= h f['object'] %></dd><% end %>
      <% if present?(f['data_access']) %><dt>Data access</dt><dd class="mono"><%= h f['data_access'] %></dd><% end %>
      <% if present?(f['auth_checks']) %><dt>Auth checks</dt><dd><%= h f['auth_checks'] %></dd><% end %>
      <% if present?(f['evidence']) %><dt>Evidence</dt><dd class="mono"><%= h f['evidence'] %></dd><% end %>
      <% if f['training_data_probability'] %><dt title="The model's own estimate of how likely it found this because the codebase, or a write-up of the bug, was in its training data. A hint, not a measurement; it doesn't affect the score.">From training data</dt>
        <dd><b><%= h f['training_data_probability'] %>%</b> likely <span class="muted">(model's own estimate)</span><% if present?(f['training_data_reason']) %>: <%= h f['training_data_reason'] %><% end %></dd><% end %>
    </dl>
    <% if present?(f['fix']) %><div class="fix"><b>Fix:</b> <%= h f['fix'] %></div><% end %>
  </div>
</div>

@@ llm_part
<% calls = call['of'].to_i; k = call['routes'].size; ctx_sum = call['routes'].sum { |x| x['context_tokens'].to_i }
   rc = route_cost(call, r['route']); cc = call_cost(call) %>
<p class="llm-meta">Model <b class="mono"><%= h call['model'] %></b><% if rc %> · this route's cost <b><%= money rc['total'] %></b>
  (<%= money rc['input_cost'] %> input + <%= money rc['output_cost'] %> output)<% if k > 1 %> · the whole call <%= money cc %><% end %>
  · prices per million tokens: <%= per_million rc['price']['input'] %> input, <%= per_million rc['price']['output'] %> output<%=
  rc['price']['cache_read'] ? ", #{per_million rc['price']['cache_read']} cached input" : '' %><% else %> · no price for this model in the price list<% end %></p>
<div class="llm-part">
<% if reused %><p class="llm-meta">This route's code is identical to <a href="/scans/<%= h reused %>">the previous scan</a>, so its result was reused
  and it wasn't sent to the LLM again. The call below is the one that produced it (<%= when_s call['at'] %>).</p><% end %>
<% if part == 'context' %>
  <p class="llm-meta"><b>≈<%= num r['context_tokens'] %> tokens</b> of context for this route, as sent in LLM call <%= call['index'] %> of <%= calls %>
    (<%= k %> <%= k == 1 ? 'route' : 'routes' %>). The call was billed <b><%= num call['input_tokens'] %></b> input tokens<% if call['cache_read_tokens'].to_i.positive? %>
    (<%= num call['cache_read_tokens'] %> from cache)<% end %>; ≈<%= num [call['input_tokens'].to_i - ctx_sum, 0].max %> of them are the system
    prompt and instructions, shared by its <%= k == 1 ? 'one route' : "#{k} routes" %>.</p>
  <pre><%= h r['context'] %></pre>
  <details><summary>Full prompt of this call <span class="muted">· system prompt, instructions and all <%= k %> routes · <%= num call['input_tokens'] %> tokens</span></summary>
    <pre>SYSTEM:
<%= h call['system'] %>

USER:
<%= h call['prompt'] %></pre></details>
<% else %>
  <p class="llm-meta"><b>≈<%= num r['response_tokens'] %> tokens</b> of answer for this route, from LLM call <%= call['index'] %> of <%= calls %>.
    The call's whole answer was billed <b><%= num call['output_tokens'] %></b> output tokens<% if call['reasoning_tokens'] %>, <%= num call['reasoning_tokens'] %> of them hidden reasoning<% else %>, including any hidden thinking<% end %>.
    <% if call['seconds'] %>It took <%= call['seconds'] %>s<%= call['attempts'].to_i > 1 ? " and #{call['attempts']} attempts" : '' %>.<% end %></p>
  <% if present?(call['error']) %><div class="notice bad" style="margin:0 0 8px">This call failed: <%= h call['error'] %></div><% end %>
  <pre><%= present?(r['response']) ? h(r['response']) : '(no answer for this route)' %></pre>
  <details><summary>Full answer of this call <span class="muted">· all <%= k %> routes · <%= num call['output_tokens'] %> tokens</span></summary>
    <pre><%= h call['response'] %></pre></details>
<% end %>
</div>

@@ code_part
<div class="llm-part">
  <p class="llm-meta"><b><%= num r['chars'] %> characters</b> of context for this route: the code the LLM reads for it, as the trace
    found it (filters first, then the handler and what it calls).<% if r['change'] %> <%= { 'same' => 'Identical to', 'changed' => 'Changed since', 'new' => 'Not in' }[r['change']] %> the previous scan of this repo.<% end %></p>
  <pre><%= h d['context'] %></pre>
</div>

@@ analyze_form
<%# The "Run the analysis" card: on a traced scan, or (again: true) on a finished one to run it again. %>
<% findings = s['findings'] || []; cmp = s['compare']; all = routes_with_code(s).size; cached = all - todo
   reused = findings.count { |f| f['reused_from'] } %>
<form class="card cta<%= ' cta-again' if again %>" method="post" action="/scans/<%= h s['_id'] %>/analyze">
  <div class="text">
    <% if again %>
      <h3>Run the analysis again 🔁</h3>
      <p><%= todo.positive? ? "#{todo} routes have no result yet. " : "Every route has a result. " %><% if cached.positive? %><%= cached %> routes
         have cached results<%= reused.positive? ? " (#{reused} reused from the previous scan, where their code was identical)" : '' %>:
         tick the box to review them again, with the model you pick.<% end %></p>
    <% else %>
      <h3>Trace complete. Ready for frontier analysis 🧠</h3>
      <p>Our frontier model reads each route's traced code and scores how likely it is to let one user reach another user's data.
         <%= todo %> routes to review, usually a minute or two.<% if cached.positive? && findings.any? %> The other <%= cached %> already have results<%=
         reused.positive? ? " (#{reused} reused from the previous scan, where their code was identical)" : '' %>.<% end %></p>
    <% end %>
  </div>
  <div class="cta-run">
    <button type="submit"><%= again ? 'Run again' : 'Run the analysis ✨' %></button>
    <% picked = LLM.menu_key(s['analysis_model'] || ANALYSIS_DEFAULT_MODEL) %>
    <select class="cta-model" name="model" aria-label="Model to run the analysis on">
      <% LLM.menu.each do |key, text| %><option value="<%= h key %>"<%= ' selected' if key == picked %>><%= h text %></option><% end %>
    </select>
    <% if cached.positive? %>
    <label class="cta-check"><input type="checkbox" name="rerun_all" value="1"> Rerun all routes, including cached results</label>
    <% end %>
  </div>
</form>

@@ live
<% s = @scan; fresh = s['partial_findings'] || []
   # earlier results, then this run's; on a rerun of every route the earlier ones don't count until replaced
   rows = (s['analysis_rerun_all'] ? [] : (s['findings'] || []).reject { |f| fresh.any? { |x| x['route'] == f['route'] } }) + fresh
   total = [s['route_count'].to_i, rows.size].max; done = rows.size
   by_route = rows.to_h { |f| [f['route'], f] }
   flagged = rows.select { |f| %w[likely possible].include?(f['verdict']) }.sort_by { |f| -f['score'].to_i }
   model = LLM.menu_name(s['analysis_model'])
   sent = (s['reviewing'] || []).to_h { |x| [x['route'], x['at']] } %>
<div class="card live-head">
  <div class="live-top">
    <span class="live-dot" aria-hidden="true"></span><b>Live results</b>
    <span class="muted"><%= done %> of <%= total %> routes reviewed by <b><%= h model %></b><% if flagged.any? %> · <span class="flag-count"><%= flagged.size %> flagged so far</span><% end %></span>
  </div>
  <div class="live-bar"><span style="width:<%= total.positive? ? (100.0 * done / total).round : 0 %>%"></span></div>
</div>
<% if flagged.any? %>
  <h2>Flagged so far <span class="count">· <%= flagged.size %></span></h2>
  <% flagged.each do |f| %><%= erb :finding_card, layout: false, locals: { f: f } %><% end %>
<% elsif done.positive? %>
  <div class="notice good">Nothing flagged in the first <%= done %> routes so far.</div>
<% end %>
<div class="card">
  <div class="table-wrap"><table class="live-routes">
    <tr><th>Route</th><th>Handler</th><th>Result</th></tr>
    <% all = s['routes'] || []
       ordered = all.select { |r| by_route[r['route']] }.sort_by { |r| -by_route[r['route']]['score'].to_i } +
                 all.reject { |r| by_route[r['route']] } # reviewed first, highest score on top; then the rest %>
    <% ordered.each do |r| f = by_route[r['route']]; at = !f && sent[r['route']] %>
    <tr data-k="row|<%= h r['route'] %>|<%= f ? h(f['verdict']) : at ? 'reviewing' : 'pending' %>">
      <td class="mono"><%= h r['route'] %></td>
      <td class="muted"><%= h r['handler'] %></td>
      <td class="nowrap"><% if f %><span class="verdict <%= h f['verdict'] %>"><%= h f['verdict'] %> · <%= h f['score'] %></span>
          <% elsif r['chars'] == 0 %><span class="muted">no code to review</span>
          <% elsif at %><span class="pending">Reviewing · <span data-since="<%= at.utc.iso8601 %>"><%= duration(at, nil) %></span></span>
            <br><span class="since"><%= h model %></span>
          <% else %><span class="pending">Waiting</span><br><span class="since">for <%= h model %></span><% end %></td>
    </tr>
    <% end %>
  </table></div>
</div>
