# llm.rb — tiny LLM client shared by route_tracer.rb and analyze_bola.rb.
#
# Keys come from the environment or a .env file (current dir, then this script's dir):
#   ANTHROPIC_API_KEY=...          -> Anthropic (default model claude-sonnet-5-5)
#   OPEN_AI_API_KEY=...            -> OpenAI    (default model gpt-5; OPENAI_API_KEY also works)
# Optional:
#   LLM_PROVIDER=anthropic|openai  pick one when both keys are set (default: anthropic)
#   LLM_MODEL=...                  override the model
#   LLM_API=decisions              use OpenAI's Decisions API (OpenAI only; see `decide` and OPTIONS below)
#   ANTHROPIC_BASE_URL / OPENAI_BASE_URL  for proxies or compatible endpoints

require "json"
require "net/http"
require "uri"

module LLM
  class Error < StandardError; end

  # Models to choose from when running one route: key => what the menu shows, and the model it asks. All are OpenAI's,
  # so they need an OpenAI key. `decisions` marks the decision model: OpenAI's Decisions API, which only gpt-6-luna
  # serves, answers typed questions with probabilities and writes no text.
  OPTIONS = {
    "gpt-6.2-astra"        => { label: "GPT-6.2 Astra", note: "flagship", model: "gpt-6.2-astra" },
    "gpt-6.2-sol"          => { label: "GPT-6.2 Sol", note: "balanced", model: "gpt-6.2-sol" },
    "gpt-6.1-terra"        => { label: "GPT-6.1 Terra", note: "cheaper", model: "gpt-6.1-terra" },
    "gpt-6-luna"           => { label: "GPT-6 Luna", note: "cheapest", model: "gpt-6-luna" },
    "gpt-6-luna:decisions" => { label: "Decision model", note: "GPT-6 Luna", model: "gpt-6-luna", decisions: true }
  }.freeze
  DEFAULT_OPTION = "default" # the model this server is set to (LLM_PROVIDER / LLM_MODEL)

  module_function

  # The options usable here: [[key, text], ...]. The server's own model comes first and isn't listed twice.
  def menu
    return [] unless available?
    items = [[DEFAULT_OPTION, "#{model} (default)"]]
    return items unless openai_key
    items + OPTIONS.reject { |_, o| !o[:decisions] && provider == :openai && o[:model] == model && !decisions? }
                   .map { |key, o| [key, "#{o[:label]} (#{o[:note]})"] }
  end

  # A key from `menu` (nil and unknown keys fall back to the default), and the name to show for it.
  def menu_key(key) = menu.any? { |k, _| k == key } ? key : DEFAULT_OPTION
  def menu_name(key) = menu.to_h.fetch(menu_key(key), describe)

  # What LLM.describe says when the script runs with this option: "openai / gpt-6.2-sol".
  def menu_describe(key)
    o = OPTIONS[menu_key(key)] or return describe
    "openai / #{o[:model]}#{' (decisions)' if o[:decisions]}"
  end

  # Environment that makes a script use this option instead of the server's model ({} for the default).
  def menu_env(key)
    o = OPTIONS[menu_key(key)] or return {}
    { "LLM_PROVIDER" => "openai", "LLM_MODEL" => o[:model], "LLM_API" => o[:decisions] ? "decisions" : "" }
  end

  # Minimal .env reader: KEY=value lines, `export` prefix and quotes allowed.
  # Never overrides variables that are already set in the environment.
  def load_dotenv
    [File.join(Dir.pwd, ".env"), File.join(__dir__, ".env")].uniq.each do |path|
      next unless File.file?(path)
      File.foreach(path, chomp: true) do |line|
        next unless line =~ /\A\s*(?:export\s+)?([A-Za-z_]\w*)\s*=\s*(.*)\z/
        key, val = Regexp.last_match(1), Regexp.last_match(2).strip
        val = val =~ /\A(["'])(.*?)\1/ ? Regexp.last_match(2) : val.sub(/\s+#.*\z/, "") # "quoted" or bare # comment
        ENV[key] = val if ENV[key].to_s.empty?
      end
    end
  end

  def anthropic_key = ENV["ANTHROPIC_API_KEY"].to_s.then { |k| k.empty? ? nil : k }
  def openai_key = (ENV["OPEN_AI_API_KEY"] || ENV["OPENAI_API_KEY"]).to_s.then { |k| k.empty? ? nil : k }

  def provider
    case ENV["LLM_PROVIDER"].to_s.downcase
    when "openai" then return :openai if openai_key
    when "anthropic" then return :anthropic if anthropic_key
    end
    return :anthropic if anthropic_key
    return :openai if openai_key
    nil
  end

  def available? = !provider.nil?
  def model = ENV["LLM_MODEL"] || (provider == :openai ? "gpt-5" : "claude-sonnet-5-5")
  def decisions? = ENV["LLM_API"] == "decisions" && provider == :openai
  def describe = available? ? "#{provider} / #{model}#{' (decisions)' if decisions?}" : "no LLM key (set ANTHROPIC_API_KEY or OPEN_AI_API_KEY in .env)"

  # Send one prompt, get the text answer. Retries rate limits / overloads / 5xx a few times.
  def ask(prompt, system: nil, max_tokens: 4000) = chat(prompt, system: system, max_tokens: max_tokens)[:text]

  # Like ask, but also returns the tokens the provider billed for the call:
  #   { text:, input_tokens:, output_tokens:, cache_read_tokens:, cache_write_tokens:, reasoning_tokens: }
  # input_tokens counts every input token (cached or not); output_tokens includes hidden thinking/reasoning.
  def chat(prompt, system: nil, max_tokens: 4000)
    raise Error, describe unless available?
    with_retries { provider == :anthropic ? ask_anthropic(prompt, system, max_tokens) : ask_openai(prompt, system, max_tokens) }
  end

  # Ask OpenAI's Decisions API about `input`. `questions` is { name => yes/no question }; the answer has the estimated
  # probability that each is true (nil when the model refused that question), and the same token counts as `chat`.
  def decide(input, questions, system: nil)
    raise Error, describe unless available?
    items = []
    items << { role: "developer", content: system, type: "message" } if system
    items << { role: "user", content: input, type: "message" }
    body = { model: model, input: items,
             questions: questions.map { |name, text| { type: "predicate", name: name.to_s, instructions: text } } }
    base = ENV.fetch("OPENAI_BASE_URL", "https://api.openai.com/v1").chomp("/")
    res = with_retries { post("#{base}/decisions", body, "authorization" => "Bearer #{openai_key}") }
    u = res["usage"] || {}
    answers = Array(res["answers"])
    { text: JSON.pretty_generate(answers), answers: answers.to_h { |a| [a["name"].to_s, a["probability"]] },
      input_tokens: u["input_tokens"].to_i, output_tokens: u["output_tokens"].to_i,
      cache_read_tokens: u.dig("input_tokens_details", "cached_tokens").to_i,
      cache_write_tokens: u.dig("input_tokens_details", "cache_write_tokens").to_i,
      reasoning_tokens: u.dig("output_tokens_details", "reasoning_tokens") }
  end

  def with_retries
    attempts = 0
    begin
      attempts += 1
      yield
    rescue Error => e
      retryable = e.message =~ /\AHTTP (429|500|502|503|504|529)\b/ || e.message.start_with?("network")
      raise unless retryable && attempts < 4
      sleep(5 * attempts)
      retry
    end
  end

  def ask_anthropic(prompt, system, max_tokens)
    base = ENV.fetch("ANTHROPIC_BASE_URL", "https://api.anthropic.com").chomp("/")
    body = { model: model, max_tokens: max_tokens, messages: [{ role: "user", content: prompt }] }
    body[:system] = system if system
    res = post("#{base}/v1/messages", body,
               "x-api-key" => anthropic_key, "anthropic-version" => "2023-06-01")
    u = res["usage"] || {}
    cache_read, cache_write = u["cache_read_input_tokens"].to_i, u["cache_creation_input_tokens"].to_i
    { text: res.fetch("content", []).select { |b| b["type"] == "text" }.map { |b| b["text"] }.join,
      input_tokens: u["input_tokens"].to_i + cache_read + cache_write, output_tokens: u["output_tokens"].to_i,
      cache_read_tokens: cache_read, cache_write_tokens: cache_write, reasoning_tokens: nil }
  end

  def ask_openai(prompt, system, max_tokens)
    base = ENV.fetch("OPENAI_BASE_URL", "https://api.openai.com/v1").chomp("/")
    messages = []
    messages << { role: "system", content: system } if system
    messages << { role: "user", content: prompt }
    # Reasoning models count hidden reasoning toward this limit, so give them room.
    body = { model: model, messages: messages, max_completion_tokens: max_tokens * 4 }
    res = post("#{base}/chat/completions", body, "authorization" => "Bearer #{openai_key}")
    u = res["usage"] || {}
    { text: res.dig("choices", 0, "message", "content").to_s,
      input_tokens: u["prompt_tokens"].to_i, output_tokens: u["completion_tokens"].to_i,
      cache_read_tokens: u.dig("prompt_tokens_details", "cached_tokens").to_i, cache_write_tokens: 0,
      reasoning_tokens: u.dig("completion_tokens_details", "reasoning_tokens") }
  end

  def post(url, body, headers)
    uri = URI(url)
    req = Net::HTTP::Post.new(uri, { "content-type" => "application/json" }.merge(headers))
    req.body = JSON.dump(body)
    res = Net::HTTP.start(uri.host, uri.port, use_ssl: uri.scheme == "https", read_timeout: 600, open_timeout: 30) do |h|
      h.request(req)
    end
    raise Error, "HTTP #{res.code}: #{res.body.to_s[0, 300]}" unless res.is_a?(Net::HTTPSuccess)
    JSON.parse(res.body)
  rescue SocketError, Timeout::Error, Errno::ECONNREFUSED, Errno::ECONNRESET, OpenSSL::SSL::SSLError => e
    raise Error, "network: #{e.class}: #{e.message}"
  end

  # Pull the first JSON array/object out of a model answer (handles ```json fences and chatter).
  def extract_json(text)
    fenced = text[/```(?:json)?\s*(.*?)```/m, 1]
    candidates = [fenced, text[/\[.*\]/m], text[/\{.*\}/m]].compact
    candidates.each do |c|
      return JSON.parse(c)
    rescue JSON::ParserError
      next
    end
    raise Error, "no JSON in answer: #{text[0, 200]}"
  end
end
