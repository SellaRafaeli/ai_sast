#!/usr/bin/env ruby
# route_tracer.rb — POC: for every HTTP route in a repo, build the tree of
# methods/files that may run when the route is hit.
#
#   ruby route_tracer.rb /path/to/repo [--out trace.json] [--depth 6] [--route posts]
#                                      [--with-source] [--all-routes] [--llm-resolve]
#
# Tracing makes no LLM calls by default. The BOLA analysis is a separate step:
#   ruby analyze_bola.rb trace.json
#
# Pipeline (each step logs what it does):
#   1. INDEX   parse every .rb (Prism), .py (python3 ast) and .js/.ts (node + typescript)
#              file into defs = {id, name, owner(class), file, lines, calls[]} -> Mongo `defs`
#   2. ROUTES  find routes: Rails routes.rb, Sinatra, Flask/FastAPI, Django urls.py, DRF routers (viewsets),
#              Express/Koa/Fastify (app.get(...)), NestJS (@Controller/@Get),
#              Remix / React Router file routes (app/routes/*: loader = GET, action = POST) -> Mongo `routes`
#   3. TRACE   BFS from each handler: look up each call name in the index,
#              resolve it with simple heuristics (+ LLM with --llm-resolve), recurse.
#   4. TRIM    keep only routes that take input (path params, a body, query args,
#              or the handler's own code reading request params; not shared auth filters)  -> Mongo `traces`
#   5. OUTPUT  trace.json (full) + trace.txt (indented, human-readable)
#              + trace.routes.tsv: every route found, kept or dropped and why (to compare route counts)
#
# Node/TS: needs `node` and the `typescript` package (npm i -g typescript).
# Mongo: set MONGO_URL (default mongodb://127.0.0.1:27017/route_tracer).
#        If the `mongo` gem is missing, an in-memory store is used instead.
# LLM:   off by default. With --llm-resolve and ANTHROPIC_API_KEY or OPEN_AI_API_KEY (env or .env,
#        see llm.rb), an LLM picks among ambiguous call targets. Otherwise ambiguous calls
#        (2..MAX_FANOUT candidates) follow all candidates.

require "prism"
require "json"
Encoding.default_external = Encoding::UTF_8 # source files are UTF-8 even under a C/ASCII locale
require "optparse"
require "set"
require_relative "llm"
require_relative "source_files"

MAX_FANOUT = 3 # follow at most this many same-named candidates for one call
MAX_SOURCE_LINES = 300 # --with-source: cap per method
# Constant receivers that are language/stdlib classes, not data access (JSON.parse, Math.max, Time.now...)
STDLIB     = %w[JSON Math Object Promise Array Date Number String Boolean Error Buffer Reflect Symbol
                Map Set URL Intl Rails File Dir Time Integer Float Hash Struct Kernel Base64 SecureRandom
                ActiveSupport Logger Process IO Regexp Thread Mutex Digest OpenSSL CSV ERB URI Net
                Faraday HTTParty BigDecimal Pathlib Path].to_set.freeze
VERBS      = %w[get post put patch delete].freeze
# Calls on unknown receivers with these names are almost never app code.
NOISY      = %w[each map select reject find_each to_s to_h to_a to_i to_json inspect
                call get set first last count size length join strip split
                present? blank? nil? empty? include? key? merge append items keys
                values format].to_set.freeze
JS_EXT     = /\.(js|jsx|mjs|cjs|ts|tsx)\z/
TEST_FILE  = /\.(test|spec|e2e)\.[cm]?[jt]sx?\z/ # foo.test.ts next to the code it tests: not served
# Remix / React Router packages whose app/routes/ folder is file-based routing
REMIX_DEP  = %r{"@remix-run/(node|react|dev|server-runtime|express|cloudflare|deno)"|"@react-router/fs-routes"}
# Code that reads request input (Ruby, Python, Node). Used by the TRIM step.
INPUT_CODE = /\bparams\b|\brequest\.(args|form|json|get_json|values|GET|POST|data|body|query_params|FILES)\b|
              \b(req|request|ctx)\.(params|query|body)\b|ctx\.request\.body|@(Param|Body|Query)\(|
              \brequest\.(formData|json|text)\(|\bsearchParams\b/x # Remix: form/JSON body, ?query

def log(step, msg) = puts("[#{step}] #{msg}")

# ─────────────────────────── store (Mongo or memory) ───────────────────────────

class Store
  def self.open(repo)
    require "mongo"
    Mongo::Logger.logger.level = Logger::WARN
    MongoStore.new(repo)
  rescue LoadError
    log(:store, "mongo gem not found -> using in-memory store (gem install mongo)")
    MemoryStore.new
  end
end

class MongoStore
  def initialize(repo)
    @repo = repo
    @db = Mongo::Client.new(ENV.fetch("MONGO_URL", "mongodb://127.0.0.1:27017/route_tracer")).database
    %i[defs routes traces].each { |c| @db[c].delete_many(repo: repo) } # fresh run per repo
    @db[:defs].indexes.create_one(repo: 1, name: 1)
    @db[:defs].indexes.create_one(repo: 1, id: 1)
    @cache = {}
    log(:store, "using Mongo #{@db.name}")
  end

  def insert(coll, docs)
    @db[coll].insert_many(docs.map { |d| d.merge("repo" => @repo) }) unless docs.empty?
  end

  def defs_named(name)
    # sorted by id, so same-named candidates (at most MAX_FANOUT followed) come in the same order every run
    @cache[name] ||= @db[:defs].find(repo: @repo, name: name).sort(id: 1).map { |d| clean(d) }
  end

  # cached: --with-source looks up every reached method of every route (~100k lookups on a big repo)
  def def_by_id(id)
    @by_id ||= {}
    return @by_id[id] if @by_id.key?(id)
    @by_id[id] = (d = @db[:defs].find(repo: @repo, id: id).first) && clean(d)
  end

  private def clean(doc) = doc.to_h.reject { |k, _| %w[_id repo].include?(k) }
end

class MemoryStore
  def initialize = (@data = Hash.new { |h, k| h[k] = [] })
  def insert(coll, docs) = @data[coll].concat(docs)
  def defs_named(name) = (@by_name ||= @data[:defs].sort_by { |d| d["id"].to_s }.group_by { |d| d["name"] })[name] || []
  def def_by_id(id) = (@by_id ||= @data[:defs].to_h { |d| [d["id"], d] })[id]
end

# ─────────────────────────── 1. INDEX: Ruby (Prism) ───────────────────────────

class RubyIndexer
  attr_reader :defs, :classes, :filters, :routes

  def initialize
    @defs = []      # every method (+ synthetic defs for Sinatra blocks)
    @classes = {}   # "Api::PostsController" => {superclass, includes, file}
    @filters = []   # before_action / skip_before_action / Sinatra `before`
    @routes = []    # Sinatra routes (Rails routes come from RailsRoutes)
  end

  def index(rel, src)
    @file = rel
    walk(Prism.parse(src).value, nil)
  end

  private

  def walk(node, owner)
    case node
    when Prism::ClassNode, Prism::ModuleNode
      name = [owner, node.constant_path.slice].compact.join("::")
      sup = node.is_a?(Prism::ClassNode) ? node.superclass&.slice : nil
      @classes[name] ||= { "superclass" => sup, "includes" => [], "file" => @file }
      walk(node.body, name) if node.body
      return
    when Prism::DefNode
      @defs << make_def(node.name.to_s, owner, node, node.body)
      return
    when Prism::CallNode
      return if handle_call(node, owner)
    end
    node&.compact_child_nodes&.each { |c| walk(c, owner) }
  end

  # Returns true if the call was consumed (don't walk inside it).
  def handle_call(node, owner)
    name = node.name.to_s
    args = node.arguments&.arguments || []

    if %w[include extend prepend].include?(name) && owner && node.receiver.nil?
      args.each { |a| @classes[owner]["includes"] << a.slice }
      return true
    end

    if name =~ /\A(prepend_)?(before|around)_(action|filter)\z/ || name =~ /\Askip_(before|around)_(action|filter)\z/
      kind = name.start_with?("skip") ? "skip" : "before"
      opts = keyword_opts(args)
      args.grep(Prism::SymbolNode).each do |s|
        @filters << { "owner" => owner, "kind" => kind, "name" => s.unescaped,
                      "only" => opts["only"], "except" => opts["except"] }
      end
      return true
    end

    # Sinatra: `get '/x' do ... end` and `before do ... end` (not in Rails routes files)
    sinatra = node.receiver.nil? && node.block.is_a?(Prism::BlockNode) && !@file.include?("config/routes")
    if sinatra && VERBS.include?(name) && args.first.is_a?(Prism::StringNode)
      path = args.first.unescaped
      d = make_def("#{name.upcase} #{path}", owner, node, node.block)
      @defs << d
      @routes << { "verb" => name.upcase, "path" => path, "framework" => "sinatra", "handler_id" => d["id"] }
      return true
    end
    if sinatra && name == "before"
      d = make_def("before_filter", owner, node, node.block)
      @defs << d
      @filters << { "scope_file" => @file, "def_id" => d["id"] }
      return true
    end
    false
  end

  def make_def(name, owner, node, body)
    loc = node.location
    { "id" => "#{@file}:#{loc.start_line}:#{name}", "name" => name, "owner" => owner, "file" => @file,
      "start" => loc.start_line, "end" => loc.end_line, "calls" => body ? calls_in(body) : [] }
  end

  # Every method call inside a body: {name, recv} where recv is nil/self/Constant/"expr".
  def calls_in(body)
    found = []
    stack = [body]
    while (n = stack.pop)
      found << n if n.is_a?(Prism::CallNode) && n.name.to_s.match?(/\A[a-z_]\w*[?!]?\z/i)
      stack.concat(n.compact_child_nodes)
    end
    found.sort_by { |n| n.location.start_offset } # source order
         .map { |n| { "name" => n.name.to_s, "recv" => recv_of(n.receiver) } }.uniq
  end

  def recv_of(r)
    case r
    when nil then nil
    when Prism::SelfNode then "self"
    when Prism::ConstantReadNode, Prism::ConstantPathNode then r.slice
    else "expr"
    end
  end

  def keyword_opts(args)
    hash = args.find { |a| a.is_a?(Prism::KeywordHashNode) }
    return {} unless hash
    hash.elements.each_with_object({}) do |el, h|
      next unless el.respond_to?(:key) && el.key.is_a?(Prism::SymbolNode)
      v = el.value
      list = v.is_a?(Prism::ArrayNode) ? v.elements : [v]
      h[el.key.unescaped] = list.select { |x| x.respond_to?(:unescaped) }.map(&:unescaped)
    end
  end
end

# ─────────────────────────── 2a. ROUTES: Rails routes.rb ───────────────────────────

class RailsRoutes
  REST = { "index" => %w[GET], "show" => %w[GET :id], "new" => %w[GET new], "create" => %w[POST],
           "edit" => %w[GET :id/edit], "update" => %w[PATCH :id], "destroy" => %w[DELETE :id] }.freeze

  def self.parse(src)
    r = new
    r.walk(Prism.parse(src).value, path: "", mod: [], resource: nil)
    r.routes
  end

  attr_reader :routes

  def initialize = (@routes = [])

  def walk(node, ctx)
    return unless node
    if node.is_a?(Prism::CallNode) && node.receiver.nil?
      return if route_call(node, ctx)
    end
    node.compact_child_nodes.each { |c| walk(c, ctx) }
  end

  private

  def route_call(node, ctx)
    name = node.name.to_s
    args = node.arguments&.arguments || []
    first = args.first
    first_s = first.respond_to?(:unescaped) ? first.unescaped : nil
    opts = hash_opts(args)
    block = node.block.is_a?(Prism::BlockNode) ? node.block.body : nil

    case name
    when "namespace"
      walk(block, ctx.merge(path: "#{ctx[:path]}/#{first_s}", mod: ctx[:mod] + [first_s]))
    when "scope"
      sub = first_s ? "#{ctx[:path]}/#{first_s.delete_prefix('/')}" : ctx[:path]
      walk(block, ctx.merge(path: sub, mod: ctx[:mod] + [opts["module"]].compact))
    when "resources", "resource"
      plural = name == "resources"
      actions = REST.keys
      actions -= %w[index] unless plural
      actions &= opts["only"] if opts["only"]
      actions -= opts["except"] if opts["except"]
      ctrl = controller_for(ctx[:mod], opts["controller"] || (plural ? first_s : "#{first_s}s"))
      base = "#{ctx[:path]}/#{first_s}"
      actions.each do |a|
        verb, suffix = REST[a]
        suffix = suffix&.delete_prefix(":id") if !plural && suffix&.start_with?(":id")
        add(verb, [base, suffix].reject { |s| s.nil? || s.empty? }.join("/").sub(%r{/+\z}, ""), ctrl, a)
      end
      member_base = plural ? "#{base}/:#{first_s.chomp('s')}_id" : base
      walk(block, ctx.merge(path: member_base, resource: { ctrl: ctrl, base: plural ? "#{base}/:id" : base }))
    when "member", "collection"
      res = ctx[:resource]
      base = name == "member" ? res[:base] : res[:base].sub(%r{/:id\z}, "")
      walk(block, ctx.merge(path: base, resource: res.merge(here: base)))
    when "root"
      ca = first_s || opts["to"]
      add("GET", ctx[:path].empty? ? "/" : ctx[:path], *split_ca(ca, ctx)) if ca
    when *VERBS
      # get 'x', to: 'c#a'   |   get 'x' => 'c#a'   |   get :search / get "search" (inside resources)
      target = opts["to"] || opts["__arrow"]
      res = ctx[:resource]
      if target
        add(name.upcase, "#{ctx[:path]}/#{(opts['__arrow_path'] || first_s).to_s.delete_prefix('/')}", *split_ca(target, ctx))
      elsif res && first_s && !first_s.include?("/")
        # Inside member/collection blocks: that path. Otherwise `on:` picks it, and by default Rails nests
        # it like a child resource: resources :users do get "x" end -> GET /users/:user_id/x -> users#x
        base = res[:here] || case opts["on"]&.first
                             when "member" then res[:base]
                             when "collection" then res[:base].sub(%r{/:id\z}, "")
                             else ctx[:path]
                             end
        add(name.upcase, "#{base}/#{first_s}", res[:ctrl], first_s)
      elsif first_s&.include?("/")
        # get 'posts/recent' (implicit controller#action from path)
        c, a = first_s.delete_prefix("/").split("/", 2)
        add(name.upcase, "#{ctx[:path]}/#{first_s.delete_prefix('/')}", controller_for(ctx[:mod], c), a) if a
      end
    else
      return false
    end
    true
  end

  def add(verb, path, ctrl, action)
    @routes << { "verb" => verb, "path" => path.empty? ? "/" : path, "framework" => "rails",
                 "controller" => ctrl, "action" => action }
  end

  def split_ca(ca, ctx)
    c, a = ca.split("#", 2)
    [controller_for(ctx[:mod], c), a]
  end

  def controller_for(mod, name)
    parts = (mod + name.split("/")).map { |p| p.split("_").map(&:capitalize).join }
    parts[-1] += "Controller"
    parts.join("::")
  end

  def hash_opts(args)
    args.select { |a| a.is_a?(Prism::KeywordHashNode) || a.is_a?(Prism::HashNode) }
        .flat_map(&:elements).each_with_object({}) do |el, h|
      next unless el.respond_to?(:key)
      v = el.value
      vals = (v.is_a?(Prism::ArrayNode) ? v.elements : [v]).select { |x| x.respond_to?(:unescaped) }.map(&:unescaped)
      if el.key.is_a?(Prism::SymbolNode)
        k = el.key.unescaped
        h[k] = %w[only except].include?(k) ? vals : vals.first
      elsif el.key.is_a?(Prism::StringNode) # 'path' => 'c#a'
        h["__arrow_path"] = el.key.unescaped
        h["__arrow"] = vals.first
      end
    end
  end
end

# ─────────────────────────── 1+2b. INDEX + ROUTES: Python (ast) ───────────────────────────

PY_INDEXER = <<~'PY'
  import ast, json, re, sys
  VERBS = {'route', 'get', 'post', 'put', 'patch', 'delete'}

  def django_path(p):  # 'orders/(?P<order_id>\d+)$' or 'orders/<int:order_id>' -> 'orders/<order_id>'
      p = re.sub(r'\(\?P<(\w+)>[^)]*\)', r'<\1>', p)
      p = re.sub(r'<\w+:(\w+)>', r'<\1>', p)
      return p.replace('^', '').replace('$', '')

  def recv_of(v):
      if isinstance(v, ast.Name): return v.id
      chain = []                       # User.objects -> ['User', 'objects'];  models.User -> ['models', 'User']
      while isinstance(v, ast.Attribute):
          chain.insert(0, v.attr); v = v.value
      if isinstance(v, ast.Name): chain.insert(0, v.id)
      return next((c for c in chain if c[:1].isupper()), 'expr')  # first class name in the chain

  def call_of(f):
      if isinstance(f, ast.Call): f = f.func
      if isinstance(f, ast.Name): return f.id, None
      if isinstance(f, ast.Attribute): return f.attr, recv_of(f.value)
      return None, None

  def calls_in(fn):
      out = []
      for root in [fn.args] + fn.body:
          for n in ast.walk(root):
              if isinstance(n, ast.Call):
                  name, recv = call_of(n.func)
                  if name in ('Depends', 'Security'):  # FastAPI dependency = implicit call
                      for a in n.args:
                          nm, rv = call_of(a)
                          if nm: out.append({'name': nm, 'recv': rv})
                  elif name:
                      out.append({'name': name, 'recv': recv})
      for d in fn.decorator_list:  # @login_required etc. (route decorators are skipped)
          nm, rv = call_of(d)
          if nm and nm not in VERBS and nm != 'before_request':
              out.append({'name': nm, 'recv': rv})
      # dedupe in source order (a set's order changes every run, and so would the trace)
      return [dict(t) for t in dict.fromkeys(tuple(sorted(c.items(), key=str)) for c in out)]

  def params_of(fn):  # handler args = path/query/body input (minus Depends() and framework args)
      a = fn.args
      pos = a.posonlyargs + a.args
      dep = set()
      pairs = list(zip(pos[len(pos) - len(a.defaults):], a.defaults)) + list(zip(a.kwonlyargs, a.kw_defaults))
      for arg, d in pairs:
          if isinstance(d, ast.Call) and call_of(d.func)[0] in ('Depends', 'Security'):
              dep.add(arg.arg)
      skip = {'self', 'cls', 'request', 'req', 'db', 'session', 'response', 'background_tasks'}
      # framework objects injected by type, whatever the argument is called (e.g. `_request: Request`)
      framework_types = {'Request', 'Response', 'WebSocket', 'HTTPConnection', 'BackgroundTasks',
                         'AsyncSession', 'Session', 'HttpRequest'}
      def injected(x):
          return x.annotation is not None and call_of(x.annotation)[0] in framework_types
      return [x.arg for x in pos + a.kwonlyargs if x.arg not in dep and x.arg not in skip and not injected(x)]

  def const_str(e):
      return e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) else None

  def ref_of(e):  # a class reference -> (module hint, name): Foo -> (None, 'Foo'), views.Foo -> ('views', 'Foo')
      if isinstance(e, ast.Subscript): e = e.value  # Generic[T]
      if isinstance(e, ast.Name): return (None, e.id)
      if isinstance(e, ast.Attribute):
          chain = [e.attr]; v = e.value
          while isinstance(v, ast.Attribute):
              chain.insert(0, v.attr); v = v.value
          if isinstance(v, ast.Name):
              return ('.'.join([v.id] + chain[:-1]), chain[-1])
      return (None, None)

  # ── Django REST Framework ──
  # Base classes from DRF itself (not in the repo) -> the standard viewset actions they bring
  DRF_ACTIONS = {'ModelViewSet': ['list', 'create', 'retrieve', 'update', 'partial_update', 'destroy'],
                 'ReadOnlyModelViewSet': ['list', 'retrieve'], 'ListModelMixin': ['list'],
                 'CreateModelMixin': ['create'], 'RetrieveModelMixin': ['retrieve'],
                 'UpdateModelMixin': ['update', 'partial_update'], 'DestroyModelMixin': ['destroy']}
  # What a router maps each standard action to: (action, verb, on the detail URL?)
  DRF_STD = [('list', 'GET', False), ('create', 'POST', False), ('retrieve', 'GET', True),
             ('update', 'PUT', True), ('partial_update', 'PATCH', True), ('destroy', 'DELETE', True)]
  _OBJ = ['get_object', 'get_queryset', 'filter_queryset', 'check_object_permissions']
  # The viewset hooks DRF's built-in action calls, which the app may override (and the serializer methods it reaches)
  DRF_HOOKS = {'list': (['get_queryset', 'filter_queryset', 'paginate_queryset', 'get_serializer_class', 'get_serializer'], []),
               'retrieve': (_OBJ + ['get_serializer_class', 'get_serializer'], []),
               'create': (['get_serializer_class', 'get_serializer', 'perform_create'], ['validate', 'create']),
               'update': (_OBJ + ['get_serializer_class', 'get_serializer', 'perform_update'], ['validate', 'update']),
               'partial_update': (_OBJ + ['get_serializer_class', 'get_serializer', 'perform_update'], ['validate', 'update']),
               'destroy': (_OBJ + ['perform_destroy'], [])}
  DRF_CODE = {  # what DRF's own (library) code for each action does, shown in place of its source
      'list': 'queryset = self.filter_queryset(self.get_queryset())\npage = self.paginate_queryset(queryset)\n'
              'return Response(self.get_serializer(page or queryset, many=True).data)',
      'retrieve': 'instance = self.get_object()  # get_queryset() -> filter_queryset() -> lookup by the URL id -> check_object_permissions()\n'
                  'return Response(self.get_serializer(instance).data)',
      'create': 'serializer = self.get_serializer(data=request.data)\nserializer.is_valid(raise_exception=True)  # serializer validate()\n'
                'self.perform_create(serializer)  # serializer.save() -> serializer create()\nreturn Response(serializer.data, status=201)',
      'update': 'instance = self.get_object()  # get_queryset() -> filter_queryset() -> lookup by the URL id -> check_object_permissions()\n'
                'serializer = self.get_serializer(instance, data=request.data, partial=partial)\nserializer.is_valid(raise_exception=True)\n'
                'self.perform_update(serializer)  # serializer.save() -> serializer update()\nreturn Response(serializer.data)',
      'destroy': 'instance = self.get_object()  # get_queryset() -> filter_queryset() -> lookup by the URL id -> check_object_permissions()\n'
                 'self.perform_destroy(instance)  # instance.delete()\nreturn Response(status=204)'}
  DRF_CODE['partial_update'] = DRF_CODE['update'].replace('partial=partial', 'partial=True')
  # Called on every request before the action (APIView.initial): permission checks, which apps override
  DRF_DISPATCH = ['dispatch', 'initial', 'get_permissions', 'check_permissions']

  res = {'defs': [], 'classes': {}, 'routes': [], 'filters': []}
  django = {}  # urls.py rel path -> its entries: routes, {'include': 'app.urls', 'prefix': 'api/'} or {'mount': <router expr>, 'prefix': 'api/'}
  pyclasses = {}  # class name -> [{name, file, line, end, head_end, bases, methods, actions, mappings, attrs}]
  imports = {}    # rel -> {local name: (module, imported name or None)}
  renv = {}       # rel -> {'assign': {name: expr}, 'register': [Call], 'named': [Call]} for files that may set up routers
  suffixes = {}   # dotted module suffix ('api.views', 'views') -> [rel]

  def module_of(rel):
      parts = rel[:-3].split('/')
      return parts[:-1] if parts[-1] == '__init__' else parts

  for path, rel in json.load(sys.stdin):
      try:
          src = open(path, encoding='utf-8', errors='replace').read()
          tree = ast.parse(src)
      except (SyntaxError, ValueError):
          res['unparsed'] = res.get('unparsed', 0) + 1  # e.g. newer syntax than this python3 knows
          continue
      mparts = module_of(rel)
      for i in range(len(mparts)):
          suffixes.setdefault('.'.join(mparts[i:]), []).append(rel)

      imp = imports[rel] = {}
      pkg = mparts if rel.endswith('__init__.py') else mparts[:-1]
      stack = list(tree.body)
      while stack:  # module-level imports, including those under if/try
          n = stack.pop()
          if isinstance(n, (ast.If, ast.Try)):
              stack.extend(n.body + n.orelse + getattr(n, 'finalbody', []) + [s for h in getattr(n, 'handlers', []) for s in h.body])
          elif isinstance(n, ast.ImportFrom):
              base = pkg[:len(pkg) - (n.level - 1)] if n.level else []
              mod = '.'.join(base + ([n.module] if n.module else []))
              for a in n.names:
                  imp[a.asname or a.name] = (mod, a.name)
          elif isinstance(n, ast.Import):
              for a in n.names:
                  imp[a.asname or a.name.split('.')[0]] = (a.name if a.asname else a.name.split('.')[0], None)

      if 'register' in src or 'Router' in src or '.urls' in src:  # may set up DRF routers: keep what evaluating them needs
          env = renv[rel] = {'assign': {}, 'register': [], 'named': []}
          for n in ast.walk(tree):
              if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                  env['assign'][n.targets[0].id] = n.value
              elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name) and n.value is not None:
                  env['assign'][n.target.id] = n.value
              elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
                  if n.func.attr in ('register', 'register_flat') and len(n.args) >= 2: env['register'].append(n)
                  elif n.func.attr in ('add', 'set_root') and n.args: env['named'].append(n)

      def visit(body, owner, cls=None):
          for node in body:
              if isinstance(node, ast.ClassDef):
                  res['classes'][node.name] = {'superclass': None, 'file': rel,
                      'includes': [b.id if isinstance(b, ast.Name) else getattr(b, 'attr', '?') for b in node.bases]}
                  first = [min([s.lineno] + [d.lineno for d in s.decorator_list]) for s in node.body
                           if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
                  info = {'name': node.name, 'file': rel, 'line': node.lineno, 'end': node.end_lineno,
                          'head_end': max(node.lineno, (first[0] if first else node.end_lineno + 1) - 1),
                          'bases': [ref_of(b) for b in node.bases], 'methods': {}, 'actions': [], 'mappings': [], 'attrs': {}}
                  for s in node.body:  # class attributes DRF reads
                      targets = s.targets if isinstance(s, ast.Assign) else [s.target] if isinstance(s, ast.AnnAssign) else []
                      for t in targets:
                          if not isinstance(t, ast.Name) or s.value is None: continue
                          if t.id in ('lookup_field', 'lookup_url_kwarg') and const_str(s.value):
                              info['attrs'][t.id] = const_str(s.value)
                          elif t.id == 'serializer_class':
                              info['attrs']['serializer_class'] = ref_of(s.value)
                          elif t.id == 'permission_classes' and isinstance(s.value, (ast.List, ast.Tuple)):
                              info['attrs']['permission_classes'] = [ref_of(e) for e in s.value.elts]
                  pyclasses.setdefault(node.name, []).append(info)
                  visit(node.body, node.name, info)
              elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                  did = f'{rel}:{node.lineno}:{node.name}'
                  res['defs'].append({'id': did, 'name': node.name, 'owner': owner, 'file': rel,
                                      'start': node.lineno, 'end': node.end_lineno, 'calls': calls_in(node),
                                      'params': params_of(node)})
                  if cls is not None:
                      cls['methods'][node.name] = did
                  for d in node.decorator_list:
                      f = d.func if isinstance(d, ast.Call) else d
                      if cls is not None and call_of(d)[0] == 'action':  # DRF @action(detail=..., methods=[...], url_path=...)
                          kw = {k.arg: k.value for k in d.keywords} if isinstance(d, ast.Call) else {}
                          ms = kw.get('methods')
                          ms = [const_str(e).upper() for e in ms.elts if const_str(e)] if isinstance(ms, (ast.List, ast.Tuple)) else []
                          cls['actions'].append({'name': node.name, 'def_id': did, 'methods': ms or ['GET'],
                                                 'detail': isinstance(kw.get('detail'), ast.Constant) and kw['detail'].value is True,
                                                 'url_path': const_str(kw.get('url_path')) or node.name})
                          continue
                      # @my_action.mapping.delete: another HTTP method of an @action, handled by this method
                      if cls is not None and isinstance(f, ast.Attribute) and isinstance(f.value, ast.Attribute) \
                              and f.value.attr == 'mapping' and isinstance(f.value.value, ast.Name):
                          cls['mappings'].append({'action': f.value.value.id, 'verb': f.attr.upper(), 'def_id': did})
                          continue
                      if not isinstance(f, ast.Attribute): continue
                      if f.attr == 'before_request':
                          res['filters'].append({'scope_file': rel, 'def_id': did})
                      elif isinstance(d, ast.Call) and f.attr in VERBS and d.args \
                              and isinstance(d.args[0], ast.Constant) and isinstance(d.args[0].value, str):
                          verbs = [f.attr.upper()]
                          if f.attr == 'route':
                              m = [k.value for k in d.keywords if k.arg == 'methods']
                              verbs = [e.value for e in m[0].elts] if m and isinstance(m[0], ast.List) else ['GET']
                          for v in verbs:
                              res['routes'].append({'verb': v, 'path': d.args[0].value,
                                                    'framework': 'flask/fastapi', 'handler_id': did, 'file': rel})
      visit(tree.body, None)

      if rel.endswith('urls.py'):  # Django: path('x/', views.fn) / path('x/', Cls.as_view()) / path('x/', include('app.urls'))
          entries = django.setdefault(rel, [])
          mounted = set()
          for n in ast.walk(tree):
              if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ('path', 're_path') \
                      and len(n.args) >= 2 and isinstance(n.args[0], ast.Constant):
                  view, prefix = n.args[1], django_path(str(n.args[0].value))
                  if isinstance(view, ast.Call) and isinstance(view.func, ast.Name) and view.func.id == 'include':
                      mod = view.args[0] if view.args else None
                      if isinstance(mod, ast.Tuple) and mod.elts: mod = mod.elts[0]  # include(('app.urls', 'ns'))
                      if isinstance(mod, ast.Constant) and isinstance(mod.value, str):
                          entries.append({'include': mod.value, 'prefix': prefix})
                      elif isinstance(mod, ast.Attribute) and mod.attr == 'urls':  # include(router.urls): a DRF router
                          entries.append({'mount': mod.value, 'prefix': prefix})
                          mounted.add(id(mod))
                      continue  # an include() is never a view itself
          for n in ast.walk(tree):  # urlpatterns += router.urls  /  [...] + router.urls: the router at this file's root
              if isinstance(n, ast.Attribute) and n.attr == 'urls' and id(n) not in mounted and not isinstance(n.ctx, ast.Store):
                  entries.append({'mount': n.value, 'prefix': ''})
          for n in ast.walk(tree):
              if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ('path', 're_path') \
                      and len(n.args) >= 2 and isinstance(n.args[0], ast.Constant):
                  view, prefix = n.args[1], django_path(str(n.args[0].value))
                  if isinstance(view, ast.Call) and isinstance(view.func, ast.Name) and view.func.id == 'include':
                      continue
                  r = {'verb': 'ANY', 'path': prefix, 'framework': 'django', 'file': rel}
                  if isinstance(view, ast.Call) and isinstance(view.func, ast.Attribute) and view.func.attr == 'as_view':
                      r['handler_class'] = recv_of(view.func.value)
                  else:
                      r['handler_name'] = call_of(view)[0]
                  entries.append(r)

  # Django include(): prefix each included urls.py's routes with the path that includes it,
  # starting from the urls.py files nothing includes (the root URLconf)
  def urls_file(mod):
      tail = mod.replace('.', '/') + '.py'
      return next((f for f in django if f == tail or f.endswith('/' + tail)), None)
  router_mounts = []  # (router expr, urls.py it's in, URL prefix)
  def expand(rel, prefix, seen):
      for e in django[rel]:
          if 'include' in e:
              tgt = urls_file(e['include'])
              if tgt and tgt not in seen:
                  expand(tgt, prefix + e['prefix'], seen | {tgt})
              continue
          if 'mount' in e:
              router_mounts.append((e['mount'], rel, prefix + e['prefix']))
              continue
          res['routes'].append(dict(e, path='/' + re.sub(r'/+', '/', prefix + e['path']).lstrip('/')))
  included = {urls_file(e['include']) for es in django.values() for e in es if 'include' in e}
  for rel in django:
      if rel not in included:
          expand(rel, '', {rel})

  # ── DRF routers: router.register('orders', OrderViewSet) -> a viewset's routes ──
  # A router value is ('root', key, base path) for a router object (DefaultRouter(), NestedSimpleRouter(...)), or
  # ('item', key, path) for what register() returns where routers nest (drf-extensions, PostHog's
  # NestedRegistryItem): registering on it nests under the parent's detail URL.
  def module_files(mod):
      return suffixes.get(mod, []) if mod else []

  def assigned(name, files, seen):  # the router `name` is bound to in one of `files`
      for f in files:
          if f in renv and name in renv[f]['assign'] and (f, name) not in seen:
              v = ev(renv[f]['assign'][name], f, seen | {(f, name)})
              if v: return v
      return None

  def from_module(mod, name, seen):  # `name` imported from `mod`: defined there, or re-exported from inside the package
      v = assigned(name, module_files(mod), seen)
      if v or not mod: return v
      pre = mod.replace('.', '/') + '/'
      return assigned(name, sorted(f for f in renv if f.startswith(pre) or ('/' + pre) in f), seen)

  aliases = {}  # named handles: routers.add('projects', item) -> routers.projects; routers.set_root(r) -> routers.root
  regs = {}     # (file, start and end of the call) -> {'root', 'path', 'viewset', 'file'}

  def ev(e, rel, seen=frozenset()):
      if e is None or len(seen) > 30: return None
      if isinstance(e, ast.Name):
          if rel in renv and e.id in renv[rel]['assign'] and (rel, e.id) not in seen:
              return ev(renv[rel]['assign'][e.id], rel, seen | {(rel, e.id)})
          mod, name = imports.get(rel, {}).get(e.id, (None, None))
          return from_module(mod, name, seen) if name else None
      if isinstance(e, ast.Attribute):
          if e.attr in aliases: return aliases[e.attr]
          if isinstance(e.value, ast.Name) and e.value.id in imports.get(rel, {}):  # api.router (module.attribute)
              mod, name = imports[rel][e.value.id]
              return from_module(f'{mod}.{name}' if name else mod, e.attr, seen)
          return None
      if not isinstance(e, ast.Call): return None
      name = call_of(e.func)[0] or ''
      if isinstance(e.func, ast.Attribute) and name in ('register', 'register_flat'):
          return register(e, rel, seen)
      if isinstance(e.func, ast.Attribute) and name in ('add', 'set_root'):
          return ev(e.args[-1], rel, seen)
      if name.startswith('Nested') and name.endswith('Router') and len(e.args) >= 2 and const_str(e.args[1]):
          parent = ev(e.args[0], rel, seen)  # drf-nested-routers: NestedSimpleRouter(router, r'orders', lookup='order')
          lookup = next((const_str(k.value) for k in e.keywords if k.arg == 'lookup'), None) or 'parent'
          base = parent[2] if parent else ''
          return ('root', f'{rel}:{e.lineno}:{e.col_offset}', f'{base}/{django_path(const_str(e.args[1]))}/<{lookup}_pk>')
      if is_router_class(e.func, rel):
          return ('root', f'{rel}:{e.lineno}:{e.col_offset}', '')
      return None

  def is_router_class(f, rel):  # DefaultRouter(), or an app's own subclass of one (PostHog's DefaultRouterPlusPlus)
      ref = ref_of(f)
      if not ref[1] or not ref[1][:1].isupper(): return False
      if ref[1].endswith('Router'): return True
      cls = find_class(ref, rel)
      return bool(cls) and any(n.endswith('Router') for n in mro(cls)[1])

  def register(e, rel, seen):
      k = (rel, e.lineno, e.col_offset, e.end_lineno, e.end_col_offset)  # chained calls share their start
      if k in regs: return regs[k]['node']
      prefix = const_str(e.args[0])
      base = ev(e.func.value, rel, seen)
      if prefix is None or not base: return None
      prefix = django_path(prefix).strip('/')
      if base[0] == 'root':
          path = f'{base[2]}/{prefix}'
      else:  # nested: under the parent's detail URL, named by the last of parents_query_lookups
          lk = e.args[3] if len(e.args) > 3 else next((x.value for x in e.keywords if x.arg == 'parents_query_lookups'), None)
          names = [const_str(x) for x in lk.elts if const_str(x)] if isinstance(lk, (ast.List, ast.Tuple)) else []
          path = f'{base[2]}/<{names[-1] if names else "parent_lookup"}>/{prefix}'
      node = ('item', base[1], path)
      regs[k] = {'root': base[1], 'path': path, 'viewset': ref_of(e.args[1]), 'file': rel, 'node': node}
      return node

  def find_class(ref, rel, exclude=None):  # the class a reference in `rel` points to, or None (e.g. a library class)
      mod, name = ref
      if not name: return None
      if mod is None and name in imports.get(rel, {}):
          mod, real = imports[rel][name]
          name = real or name
      elif mod is not None:  # views.Foo / app.views.Foo: resolve the first part through this file's imports
          head, _, rest = mod.partition('.')
          if head in imports.get(rel, {}):
              m, n = imports[rel][head]
              mod = '.'.join(x for x in ([m, n] if n else [m]) + ([rest] if rest else []) if x)
      cands = [c for c in pyclasses.get(name, []) if c is not exclude]
      if not cands: return None
      if mod is None:  # defined in this file, or a star import
          same = [c for c in cands if c['file'] == rel]
          return same[0] if same else (cands[0] if len(cands) == 1 else None)
      files = module_files(mod)
      hit = [c for c in cands if c['file'] in files]
      if hit: return hit[0]
      pre = mod.replace('.', '/') + '/'
      inside = [c for c in cands if c['file'].startswith(pre) or ('/' + pre) in c['file']]
      if inside: return inside[0]  # re-exported by the package's __init__
      return cands[0] if files and len(cands) == 1 else None  # the module isn't in the repo: a library class

  def mro(cls):  # the class and its in-repo ancestors (closest first), and every base class name seen
      out, names, queue = [], set(), [cls]
      while queue:
          c = queue.pop(0)
          if any(c is x for x in out): continue
          out.append(c)
          for b in c['bases']:
              if b[1]: names.add(b[1])
              p = find_class(b, c['file'], exclude=c)
              if p: queue.append(p)
      return out, names

  def method(chain, name):
      return next((c['methods'][name] for c in chain if name in c['methods']), None)

  def attr(chain, name):
      return next(((c['attrs'][name], c['file']) for c in chain if name in c['attrs']), (None, None))

  for _ in range(3):  # named handles can be built from other named handles
      for rel in sorted(renv):
          for c in renv[rel]['named']:
              v = ev(c.args[-1], rel)
              if not v: continue
              if c.func.attr == 'set_root': aliases['root'] = v
              elif len(c.args) >= 2 and const_str(c.args[0]): aliases[const_str(c.args[0])] = v
  for rel in sorted(renv):
      for c in renv[rel]['register']:
          register(c, rel, frozenset())
  mounts = {}  # router key -> URL prefix it's served under
  for expr, rel, prefix in router_mounts:
      v = ev(expr, rel)
      if v and v[0] == 'root': mounts.setdefault(v[1], prefix)

  synth = {}  # synthetic defs, by id
  def calls_to(ids):
      return [{'def_id': i, 'name': i.rsplit(':', 1)[-1], 'recv': 'self'} for i in dict.fromkeys(ids) if i]

  def class_def(cls, chain):  # the viewset's class attributes (queryset, permission_classes, ...) and its permission checks
      did = f"{cls['file']}:{cls['line']}:{cls['name']}"
      if did not in synth:
          ids = [method(chain, m) for m in DRF_DISPATCH]
          perms, pfile = attr(chain, 'permission_classes')
          for p in perms or []:
              pc = find_class(p, pfile)
              if pc:
                  pchain = mro(pc)[0]
                  ids += [method(pchain, 'has_permission'), method(pchain, 'has_object_permission')]
          synth[did] = {'id': did, 'name': '(class attributes)', 'owner': cls['name'], 'file': cls['file'],
                        'start': cls['line'], 'end': cls['head_end'], 'calls': calls_to(ids), 'params': []}
      return did

  def builtin_action(cls, chain, action):  # an action the viewset inherits from DRF: its hooks, as overridden in the repo
      did = f"{cls['file']}:{cls['line']}:{cls['name']}.{action}"
      if did not in synth:
          hooks, ser_methods = DRF_HOOKS[action]
          ids = [method(chain, h) for h in hooks]
          ser, sfile = attr(chain, 'serializer_class')
          sc = ser and find_class(ser, sfile)
          if sc:
              schain = mro(sc)[0]
              ids += [method(schain, m) for m in ser_methods]
          code = f"# {cls['name']}.{action}: DRF's built-in action (library code, not in the repo). It runs:\n{DRF_CODE[action]}\n"
          synth[did] = {'id': did, 'name': action, 'owner': cls['name'], 'file': cls['file'], 'start': cls['line'],
                        'end': cls['line'], 'calls': calls_to(ids), 'params': [], 'code': code}
      return did

  for k in sorted(regs):
      r = regs[k]
      cls = find_class(r['viewset'], r['file'])
      if not cls: continue
      chain, base_names = mro(cls)
      inherited = {a for n in base_names for a in DRF_ACTIONS.get(n, [])}
      lk = attr(chain, 'lookup_url_kwarg')[0] or attr(chain, 'lookup_field')[0] or 'pk'
      base = '/' + re.sub(r'/+', '/', mounts.get(r['root'], '') + '/' + r['path'] + '/').lstrip('/')
      common = {'framework': 'drf', 'file': cls['file'], 'middleware': [{'def_id': class_def(cls, chain)}]}
      for action, verb, detail in DRF_STD:
          hid = method(chain, action) or (action in inherited and builtin_action(cls, chain, action))
          if hid:
              res['routes'].append(dict(common, verb=verb, path=base + (f'<{lk}>/' if detail else ''), handler_id=hid))
      done = set()
      for c in chain:
          for a in c['actions']:
              if a['name'] in done: continue
              done.add(a['name'])
              path = base + (f'<{lk}>/' if a['detail'] else '') + django_path(a['url_path']).strip('/') + '/'
              extra = {m['verb']: m['def_id'] for cc in chain for m in cc['mappings'] if m['action'] == a['name']}
              for verb in list(dict.fromkeys(a['methods'] + list(extra))):
                  res['routes'].append(dict(common, verb=verb, path=path, handler_id=extra.get(verb, a['def_id'])))
  res['defs'].extend(synth.values())
  res['python'] = sys.version.split()[0]
  json.dump(res, sys.stdout)
PY

def index_python(files)
  return { "defs" => [], "classes" => {}, "routes" => [], "filters" => [] } if files.empty?
  out = IO.popen(["python3", "-I", "-c", PY_INDEXER], "r+") do |io|
    io.write(JSON.dump(files))
    io.close_write
    io.read
  end
  res = JSON.parse(out)
  if res["unparsed"].to_i.positive?
    log(:index, "python3 #{res['python']} couldn't parse #{res['unparsed']} of #{files.size} .py files -> skipped " \
                "(syntax error, or syntax newer than this Python)")
  end
  res
rescue Errno::ENOENT
  log(:index, "python3 not found -> skipping #{files.size} .py files")
  { "defs" => [], "classes" => {}, "routes" => [], "filters" => [] }
end

# ─────────────────────────── 1+2c. INDEX + ROUTES: Node (TypeScript compiler) ───────────────────────────

JS_INDEXER = <<~'JS'
  const ts = require('typescript'), fs = require('fs');
  if (!ts.ScriptKind) {  // TypeScript 7+ (native compiler) has no JS compiler API
    console.log(`typescript ${ts.version || '?'} has no compiler API; run \`npm install\` next to route_tracer.rb (pins typescript 5)`);
    process.exit(1);
  }
  const VERBS = new Set(['get', 'post', 'put', 'patch', 'delete', 'all']);
  const NEST = { Get: 'GET', Post: 'POST', Put: 'PUT', Patch: 'PATCH', Delete: 'DELETE', All: 'ANY' };
  // Receivers that are HTTP *clients* or maps, not servers: axios.get('/x'), cache.get(...)
  const NOT_SERVER = /axios|http|fetch|client|api|request|\$|cache|map|params|headers|storage|query/i;
  // Calls that wrap a route handler rather than being middleware: asyncHandler(fn), catchErrors(ctrl.show)
  const WRAPPER = /async|wrap|catch|handler|controller/i;
  const res = { defs: [], classes: {}, routes: [], filters: [] };
  const P = require('path').posix;
  const joinPath = (...p) => '/' + p.filter(Boolean).map(s => s.replace(/^\/+|\/+$/g, '')).filter(Boolean).join('/');
  // For mounted-router prefixes: app.use('/api', x) calls, and each file's local require/import names.
  const mounts = [];      // { file, prefix, spec } (require('./x') inline) or { file, prefix, name }
  const requires = {};    // file -> { localName: resolved file }
  let relSet = new Set();
  let remixDirs = [];     // Remix route folders, e.g. 'apps/webapp/app/routes/'

  let input = '';
  process.stdin.on('data', d => input += d).on('end', () => {
    const { files, remix_dirs } = JSON.parse(input);
    remixDirs = remix_dirs || [];
    relSet = new Set(files.map(f => f[1]));
    for (const [path, rel] of files) indexFile(path, rel);
    applyMountPrefixes();
    process.stdout.write(JSON.stringify(res));
  });

  // './routes/users' required from 'src/server.js' -> 'src/routes/users.js' (only files we indexed)
  function resolveModule(fromRel, spec) {
    if (!spec || !spec.startsWith('.')) return null;
    const base = P.normalize(P.join(P.dirname(fromRel), spec));
    const exts = ['.js', '.ts', '.jsx', '.tsx', '.mjs', '.cjs'];
    return [base, ...exts.map(x => base + x), ...exts.map(x => `${base}/index${x}`)].find(c => relSet.has(c)) || null;
  }

  // Prefix each Express route's path with where its router is mounted. A file's prefix comes from
  //   1. an explicit mount of it:   app.use('/api', require('./routes'))   or   app.use('/api', routes(router))
  //   2. otherwise, the longest prefix of a file that requires it (routes/index.js requiring routes/users.js)
  // plus, within one file, mounts of a local router variable:  r.get('/x'); app.use('/v1', r)
  function applyMountPrefixes() {
    const explicit = {}, implicit = {}, local = [];
    for (const m of mounts) {
      const mod = m.spec ? resolveModule(m.file, m.spec) : (requires[m.file] || {})[m.name];
      if (mod) (explicit[mod] ||= []).push(m);
      else if (m.name) local.push(m);
    }
    for (const [file, names] of Object.entries(requires))
      for (const mod of new Set(Object.values(names))) (implicit[mod] ||= []).push(file);
    const memo = {}, visiting = new Set();
    const prefixOf = f => {
      if (f in memo) return memo[f];
      if (visiting.has(f)) return '';
      visiting.add(f);
      let p = '';
      if (explicit[f]) p = joinPath(prefixOf(explicit[f][0].file), explicit[f][0].prefix);
      else for (const src of implicit[f] || []) { const q = prefixOf(src); if (q.length > p.length) p = q; }
      visiting.delete(f);
      return (memo[f] = p === '/' ? '' : p);
    };
    for (const r of res.routes) {
      if (r.framework !== 'express') continue;
      let p = prefixOf(r.file);
      const m = local.find(m => m.file === r.file && m.name === r.recv);
      if (m) p = joinPath(p, m.prefix);
      if (p && p !== '/') { r.path = joinPath(p, r.path); r.mount_prefix = p; }
    }
  }

  function indexFile(path, rel) {
    let src; try { src = fs.readFileSync(path, 'utf8'); } catch { return; }
    const kind = /\.tsx$/.test(rel) ? ts.ScriptKind.TSX : /\.ts$/.test(rel) ? ts.ScriptKind.TS
               : /\.jsx$/.test(rel) ? ts.ScriptKind.JSX : ts.ScriptKind.JS;
    const sf = ts.createSourceFile(path, src, ts.ScriptTarget.Latest, true, kind);
    const line = n => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;
    const endLine = n => sf.getLineAndCharacterOfPosition(n.getEnd()).line + 1;
    const isFn = n => n && (ts.isArrowFunction(n) || ts.isFunctionExpression(n));
    const str = n => n && (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) ? n.text : null;
    const decs = n => (ts.canHaveDecorators && ts.canHaveDecorators(n) ? ts.getDecorators(n) : n.decorators) || [];
    const decName = d => (ts.isCallExpression(d.expression) ? d.expression.expression : d.expression).getText(sf);
    const decArgs = d => ts.isCallExpression(d.expression) ? [...d.expression.arguments] : [];
    const isConst = s => /^[A-Z]/.test(s || '');

    const defIds = new Map(); // declaration node -> its def id (for Remix loader/action exports)
    function addDef(name, owner, node, body) {
      const id = `${rel}:${line(node)}:${name}`;
      res.defs.push({ id, name, owner, file: rel, start: line(node), end: endLine(node), calls: body ? callsIn(body) : [] });
      defIds.set(node, id);
      return id;
    }
    function recvOf(e) {
      if (e.kind === ts.SyntaxKind.ThisKeyword) return 'self';
      const last = ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : null;
      return isConst(last) ? last : 'expr'; // UserService.find -> constant; userService.find -> any object
    }
    function callOf(e) {
      if (ts.isIdentifier(e)) return [e.text, null];
      if (ts.isPropertyAccessExpression(e)) return [e.name.text, recvOf(e.expression)];
      return [null, null];
    }
    function callsIn(body) {
      const out = [], seen = new Set();
      const push = (name, recv) => { const k = name + '|' + recv; if (!seen.has(k)) { seen.add(k); out.push({ name, recv }); } };
      (function walk(n) {
        if (ts.isCallExpression(n)) { const [nm, rv] = callOf(n.expression); if (nm) push(nm, rv); }
        else if (ts.isNewExpression(n) && ts.isIdentifier(n.expression)) push('constructor', n.expression.text);
        ts.forEachChild(n, walk);
      })(body);
      return out;
    }
    // A middleware/handler argument -> {def_id} (inline fn) or {name, recv} (a reference), plus
    // `module` when the name came from require/import of an app file (const ctrl = require('../controllers/notes'))
    function ref(a, synth) {
      if (isFn(a)) return { def_id: addDef(synth, null, a, a.body) };
      const module = (requires[rel] || {})[baseIdent(a)];
      if (ts.isIdentifier(a)) return { name: a.text, ...(module && { module }) };
      if (ts.isPropertyAccessExpression(a)) {             // ctrl.show / UserController.show
        const r = recvOf(a.expression);
        return { name: a.name.text, recv: r === 'expr' || r === 'self' ? null : r, ...(module && { module }) };
      }
      if (ts.isCallExpression(a)) {                       // asyncHandler(fn) / auth('admin') / h.bind(x)
        const inner = a.arguments.find(isFn);
        if (inner) return { def_id: addDef(synth, null, inner, inner.body) };
        if (ts.isPropertyAccessExpression(a.expression) && a.expression.name.text === 'bind') return ref(a.expression.expression, synth);
        const wrapped = a.arguments.find(x => ts.isIdentifier(x) || ts.isPropertyAccessExpression(x));
        if (wrapped && WRAPPER.test(a.expression.getText(sf))) return ref(wrapped, synth);   // asyncHandler(ctrl.show)
        const [nm, rv] = callOf(a.expression);
        if (nm) return { name: nm, recv: isConst(rv) ? rv : null };
      }
      return null;
    }
    // require('./x'), require('./x').y, require('./x')(opts) -> './x'
    function requireSpec(n) {
      while (n && (ts.isPropertyAccessExpression(n) || ts.isCallExpression(n))) {
        if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === 'require') return str(n.arguments[0]);
        n = n.expression;
      }
      return null;
    }
    // Leftmost identifier: router.route('/x').get -> router;  routes(router) -> routes
    function baseIdent(n) {
      while (n && (ts.isPropertyAccessExpression(n) || ts.isCallExpression(n))) n = n.expression;
      return n && ts.isIdentifier(n) ? n.text : null;
    }
    // Remember local names bound to app files: const x = require('./x'), const { a } = require(...), import x from './x'
    function noteRequire(names, spec) {
      const mod = resolveModule(rel, spec);
      if (mod) for (const nm of names) (requires[rel] ||= {})[nm] = mod;
    }
    // router.route('/x').get(...).put(...): the path of the .route() call at the bottom of the chain
    function chainPath(n) {
      while (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
        const nm = n.expression.name.text;
        if (nm === 'route') return str(n.arguments[0]);
        if (!VERBS.has(nm)) return null;
        n = n.expression.expression;
      }
      return null;
    }
    // The handler is the last function-like argument; arguments before it are middleware. Arguments
    // after it (e.g. a trailing guard.check([...])) only run if the handler calls next(), so they
    // don't protect it and are dropped. If nothing looks like a handler, the last argument is used.
    function splitHandler(list) {
      const flat = list.flatMap(a => ts.isArrayLiteralExpression(a) ? [...a.elements] : [a]);
      const handlerLike = a => isFn(a) || ts.isIdentifier(a) || ts.isPropertyAccessExpression(a)
        || (ts.isCallExpression(a) && (a.arguments.some(isFn) || WRAPPER.test(a.expression.getText(sf))));
      let hi = flat.length - 1;
      while (hi > 0 && !handlerLike(flat[hi])) hi--;
      return [flat.slice(0, hi), flat[hi]];
    }
    // Express / Koa-router / Fastify:  app.get('/x', mw1, mw2, handler),  router.route('/x').get(mw, handler),
    // app.use(mw)  and  app.use('/prefix', router)
    function routeCall(n) {
      const e = n.expression;
      if (!ts.isPropertyAccessExpression(e)) return;
      const verb = e.name.text, args = [...n.arguments];
      const chained = VERBS.has(verb) && !str(args[0]) ? chainPath(e.expression) : null;
      if (!chained && NOT_SERVER.test(e.expression.getText(sf))) return;
      if (verb === 'use' && args.length && !str(args[0])) {           // global middleware in this file
        for (const a of args) { const r = ref(a, 'middleware'); if (r) res.filters.push({ scope_file: rel, ...r }); }
        return;
      }
      if (verb === 'use' && args.length >= 2 && str(args[0]).startsWith('/')) {   // mounted router
        const target = args[args.length - 1], spec = requireSpec(target);
        mounts.push({ file: rel, prefix: str(args[0]), ...(spec ? { spec } : { name: baseIdent(target) }) });
        return;
      }
      const path = chained || str(args[0]);
      const rest = chained ? args : args.slice(1);
      if (!VERBS.has(verb) || !rest.length || !path || !path.startsWith('/')) return;
      const v = verb === 'all' ? 'ANY' : verb.toUpperCase();
      const [mws, last] = splitHandler(rest);
      const h = ref(last, `${v} ${path}`);
      if (!h) return;
      res.routes.push({ verb: v, path, framework: 'express', file: rel, recv: baseIdent(e.expression),
                        middleware: mws.map(a => ref(a, 'middleware')).filter(Boolean),
                        ...(h.def_id ? { handler_id: h.def_id } : { handler_name: h.name, handler_recv: h.recv, handler_module: h.module }) });
    }
    // NestJS @UseGuards(AuthGuard, new RolesGuard()) -> calls to Guard#canActivate
    const guards = d => decName(d) !== 'UseGuards' ? [] : decArgs(d).map(a =>
      ts.isIdentifier(a) ? { name: 'canActivate', recv: a.text }
      : ts.isNewExpression(a) && ts.isIdentifier(a.expression) ? { name: 'canActivate', recv: a.expression.text }
      : ts.isCallExpression(a) ? { name: a.expression.getText(sf) } : null).filter(Boolean);

    function visitClass(n, owner) {
      const name = n.name ? n.name.text : 'AnonymousClass';
      const ext = (n.heritageClauses || []).find(h => h.token === ts.SyntaxKind.ExtendsKeyword);
      res.classes[name] = { superclass: ext ? ext.types[0].expression.getText(sf) : null, includes: [], file: rel };
      const ctrl = decs(n).find(d => decName(d) === 'Controller');
      const prefix = ctrl ? (str(decArgs(ctrl)[0]) || '') : null;
      const classGuards = decs(n).flatMap(guards);
      for (const m of n.members) {
        let id = null;
        if ((ts.isMethodDeclaration(m) || ts.isConstructorDeclaration(m)) && m.body)
          id = addDef(ts.isConstructorDeclaration(m) ? 'constructor' : m.name.getText(sf), name, m, m.body);
        else if (ts.isPropertyDeclaration(m) && isFn(m.initializer))  // handle = async (req, res) => {...}
          id = addDef(m.name.getText(sf), name, m, m.initializer.body);
        if (!id || prefix === null) continue;
        const http = decs(m).find(d => NEST[decName(d)]);
        if (http) res.routes.push({ verb: NEST[decName(http)], path: joinPath(prefix, str(decArgs(http)[0])),
                                    framework: 'nestjs', file: rel, handler_id: id,
                                    middleware: [...classGuards, ...decs(m).flatMap(guards)] });
      }
      ts.forEachChild(n, c => visit(c, name)); // routes may be registered inside methods
    }

    function visit(n, owner) {
      if (ts.isVariableDeclaration(n) && n.initializer && requireSpec(n.initializer)) {
        const names = ts.isIdentifier(n.name) ? [n.name.text]
          : ts.isObjectBindingPattern(n.name) ? n.name.elements.map(el => el.name.getText(sf)) : [];
        noteRequire(names, requireSpec(n.initializer));
      } else if (ts.isImportDeclaration(n) && n.importClause && str(n.moduleSpecifier)) {
        const c = n.importClause, b = c.namedBindings;
        noteRequire([c.name && c.name.text, ...(b && ts.isNamespaceImport(b) ? [b.name.text] : []),
                     ...(b && ts.isNamedImports(b) ? b.elements.map(el => el.name.text) : [])].filter(Boolean),
                    str(n.moduleSpecifier));
      }
      if (ts.isClassDeclaration(n) || ts.isClassExpression(n)) return visitClass(n, owner);
      if (ts.isFunctionDeclaration(n) && n.name && n.body) addDef(n.name.text, owner, n, n.body);
      else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && isFn(n.initializer))
        addDef(n.name.text, owner, n, n.initializer.body);                       // const show = async (req, res) => {}
      else if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer && ts.isCallExpression(n.initializer)
               && n.initializer.arguments.some(isFn) && n.parent.parent.parent === sf)   // top-level only
        addDef(n.name.text, owner, n, n.initializer);  // const show = asyncHandler(async (req, res) => {}) / dashboardAction({...}, fn)
      else if (ts.isPropertyAssignment(n) && isFn(n.initializer))
        addDef(n.name.getText(sf), owner, n, n.initializer.body);                // module.exports = { show: function () {} }
      else if (ts.isMethodDeclaration(n) && ts.isObjectLiteralExpression(n.parent) && n.body)
        addDef(n.name.getText(sf), owner, n, n.body);                            // { show(req, res) {} }
      else if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken
               && ts.isPropertyAccessExpression(n.left) && isFn(n.right))
        addDef(n.left.name.text, owner, n, n.right.body);                        // exports.show = (req, res) => {}
      else if (ts.isCallExpression(n)) routeCall(n);
      ts.forEachChild(n, c => visit(c, owner));
    }
    visit(sf, null);
    const routeId = remixRouteId(rel);
    if (routeId !== null) remixExports(routeId);

    // Remix route module: `export async function loader` (GET) / `export const action = builder(opts, fn)` (POST;
    // an action serves every non-GET method). A builder call (createLoaderApiRoute({...}, handler), withAdminApi(fn))
    // becomes one def spanning the whole call, so its auth/findResource options and the handler are all traced.
    function remixExports(routeId) {
      const locals = {};
      for (const st of sf.statements) {
        if (ts.isFunctionDeclaration(st) && st.name) locals[st.name.text] = st;
        else if (ts.isVariableStatement(st))
          for (const d of st.declarationList.declarations) if (ts.isIdentifier(d.name)) locals[d.name.text] = d;
      }
      const exported = st => ((ts.getModifiers ? ts.getModifiers(st) : st.modifiers) || [])
        .some(m => m.kind === ts.SyntaxKind.ExportKeyword);
      const unwrap = e => { while (e && (ts.isAsExpression(e) || ts.isParenthesizedExpression(e) || (ts.isSatisfiesExpression && ts.isSatisfiesExpression(e)))) e = e.expression; return e; };
      const fromDecl = (name, decl, seen = new Set()) => {
        if (seen.has(decl)) return null;
        seen.add(decl);
        if (defIds.has(decl)) return { def_id: defIds.get(decl) };          // function loader() {} / const loader = async () => {}
        const e = unwrap(decl.initializer);
        if (!e) return null;
        if (ts.isCallExpression(e)) return { def_id: addDef(name, null, decl, e) };   // builder(opts, handler)
        if (ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.expression)) {     // route.loader, const route = builder(...)
          const v = locals[e.expression.text];
          if (v && ts.isVariableDeclaration(v) && v.initializer) return { def_id: addDef(name, null, v, v.initializer) };
        }
        if (ts.isIdentifier(e) && locals[e.text]) return fromDecl(name, locals[e.text], seen);  // const loader = myLoader
        return ref(e, name);                                                  // an imported function
      };
      const found = {};
      const want = n => n === 'loader' || n === 'action';
      for (const st of sf.statements) {
        if (ts.isFunctionDeclaration(st) && st.name && want(st.name.text) && exported(st)) found[st.name.text] = fromDecl(st.name.text, st);
        else if (ts.isVariableStatement(st) && exported(st)) {
          for (const d of st.declarationList.declarations)
            if (ts.isIdentifier(d.name) && want(d.name.text)) found[d.name.text] = fromDecl(d.name.text, d);
        } else if (ts.isExportDeclaration(st) && st.exportClause && ts.isNamedExports(st.exportClause)) {
          for (const el of st.exportClause.elements) {                       // export { action, loader } [from '...']
            const exp = el.name.text, local = (el.propertyName || el.name).text;
            if (!want(exp)) continue;
            const spec = st.moduleSpecifier && str(st.moduleSpecifier);
            if (spec) found[exp] = { name: local, module: resolveModule(rel, spec) || undefined };
            else if (locals[local]) found[exp] = fromDecl(exp, locals[local]);
            else found[exp] = { name: local, module: (requires[rel] || {})[local] };
          }
        }
      }
      const path = remixPath(routeId);
      for (const exp of ['loader', 'action']) {
        const h = found[exp];
        if (!h) continue;
        res.routes.push({ verb: exp === 'loader' ? 'GET' : 'POST', path, framework: 'remix', file: rel, remix_export: exp, middleware: [],
                          ...(h.def_id ? { handler_id: h.def_id } : { handler_name: h.name, handler_recv: h.recv, handler_module: h.module }) });
      }
    }
  }

  // 'apps/webapp/app/routes/api.v1.runs.$runParam.ts' -> 'api.v1.runs.$runParam' (flat routes: a file in the
  // routes folder, or a folder with route.tsx / index.tsx in it). Other files in such folders aren't routes.
  function remixRouteId(rel) {
    for (const d of remixDirs) {
      if (!rel.startsWith(d)) continue;
      const parts = rel.slice(d.length).split('/');
      if (parts.length === 1) return parts[0].replace(/\.[cm]?[jt]sx?$/, '');
      if (parts.length === 2 && /^(route|index)\.[cm]?[jt]sx?$/.test(parts[1])) return parts[0];
    }
    return null;
  }

  // Remix v2 flat-route file name -> URL path:  '.' = '/',  $x = :x,  lone $ = *,  _index = the parent's path,
  // _layout. = pathless (no segment),  users_. = not nested (still /users),  (x) = optional,  [.] = a literal '.'
  function remixPath(id) {
    const segs = []; let cur = '', esc = false;
    for (const ch of id) {
      if (ch === '[') esc = true; else if (ch === ']') esc = false;
      if (ch === '.' && !esc) { segs.push(cur); cur = ''; } else cur += ch;
    }
    segs.push(cur);
    const out = [];
    for (let s of segs) {
      if (s === '_index' || s === '' || s.startsWith('_')) continue;
      if (!s.endsWith(']')) s = s.replace(/_$/, '');
      let optional = false;
      if (/^\(.*\)$/.test(s)) { optional = true; s = s.slice(1, -1); }
      s = s === '$' ? '*' : s.replace(/^\$/, ':');
      out.push(s.replace(/\[([^\]]*)\]/g, '$1') + (optional ? '?' : ''));
    }
    return '/' + out.join('/');
  }
JS

def index_js(files, remix_dirs = [])
  empty = { "defs" => [], "classes" => {}, "routes" => [], "filters" => [] }
  return empty if files.empty?
  # Find the `typescript` package: next to this script (pinned to 5.x by package.json), then NODE_PATH, then global.
  global = `npm root -g 2>/dev/null`.strip rescue ""
  paths = [File.join(__dir__, "node_modules"), ENV["NODE_PATH"], global]
  env = { "NODE_PATH" => paths.reject { |p| p.nil? || p.empty? }.join(File::PATH_SEPARATOR) }
  out = IO.popen(env, ["node", "-e", JS_INDEXER], "r+", err: %i[child out]) do |io|
    io.write(JSON.dump({ "files" => files, "remix_dirs" => remix_dirs }))
    io.close_write
    io.read
  end
  JSON.parse(out)
rescue Errno::ENOENT
  log(:index, "node not found -> skipping #{files.size} JS/TS files")
  empty
rescue JSON::ParserError
  log(:index, "JS indexer failed -> skipping JS/TS files (is `typescript` installed? npm i -g typescript)\n#{out.to_s[0, 400]}")
  empty
end

# ─────────────────────────── 3. TRACE ───────────────────────────

class Tracer
  def initialize(store, classes, filters, repo, depth, with_source: false, llm: false)
    @store, @classes, @filters, @repo, @depth = store, classes, filters, repo, depth
    @with_source = with_source
    @llm = llm
    @llm_cache = {}
    @file_lines = {}
  end

  # The code of one def, read from the repo (capped so one huge method can't blow up the doc).
  def source_of(d)
    # a def standing for library code (a DRF built-in action) carries a description of it instead
    return { "id" => d["id"], "label" => label(d), "file" => d["file"], "lines" => "#{d['start']}-#{d['end']}", "code" => d["code"] } if d["code"]
    lines = @file_lines[d["file"]] ||= File.readlines(File.join(@repo, d["file"]))
    body = lines[(d["start"] - 1)...d["end"]] || []
    body = body.first(MAX_SOURCE_LINES) + ["# ... (#{body.size - MAX_SOURCE_LINES} more lines truncated)\n"] if body.size > MAX_SOURCE_LINES
    { "id" => d["id"], "label" => label(d), "file" => d["file"], "lines" => "#{d['start']}-#{d['end']}", "code" => body.join }
  end

  # ── languages: a Ruby call never resolves to a Python/JS def, and vice versa ──
  def lang_of(file)
    case file.to_s
    when /\.rb\z/ then "rb"
    when /\.py\z/ then "py"
    else "js"
    end
  end

  def defs_in(name, lang) = @store.defs_named(name).select { |d| lang_of(d["file"]) == lang }

  # ── class hierarchy helpers (classes are keyed "lang:Name", e.g. "rb:Api::PostsController") ──
  def find_class(name, lang)
    return nil unless name
    key = "#{lang}:#{name}"
    return key if @classes.key?(key)
    short = name.split("::").last
    @classes.keys.find { |k| k.start_with?("#{lang}:") && k.delete_prefix("#{lang}:").split("::").last == short }
  end

  def class_of(d) = find_class(d["owner"], lang_of(d["file"]))
  def plain(key) = key&.split(":", 2)&.last

  # [C, its superclass, included modules, ...] (closest first)
  def ancestors(owner, lang)
    out, queue = [], [find_class(owner, lang)].compact
    while (c = queue.shift)
      next if out.include?(c)
      out << c
      info = @classes[c]
      queue.concat(([info["superclass"]] + info["includes"]).filter_map { |n| find_class(n, lang) })
    end
    out
  end

  # The controller's action method: defined on the controller itself (its full name, so UsersController
  # never picks up Api::V1::UsersController#show) or inherited from a superclass/concern.
  def rails_action(route)
    cands = defs_in(route["action"], "rb")
    ancestors(route["controller"], "rb").each do |c|
      d = cands.find { |x| class_of(x) == c }
      return d if d
    end
    nil
  end

  # Rails renders a view with no action method ("implicit action") when the template exists
  def rails_view?(route)
    dir = route["controller"].delete_suffix("Controller").split("::")
                             .map { |p| p.gsub(/([a-z\d])([A-Z])/, '\1_\2').downcase }.join("/")
    Dir.glob(File.join(@repo, "app/views", dir, "#{route['action']}.*")).any?
  end

  # ── route → handler def + the filters that run before it ──
  def entry_for(route)
    case route["framework"]
    when "rails"
      handler = rails_action(route)
      chain = ancestors(route["controller"], "rb").reverse # base class first
      active = []
      chain.each do |c|
        @filters.select { |f| f["owner"] == plain(c) && f["name"] }.each do |f|
          next if f["only"] && !f["only"].include?(route["action"])
          next if f["except"]&.include?(route["action"])
          f["kind"] == "skip" ? active.delete(f["name"]) : active |= [f["name"]]
        end
      end
      filter_defs = active.filter_map do |fname|
        cands = defs_in(fname, "rb")
        cands.find { |d| chain.include?(class_of(d)) } || cands.first ||
          { "id" => "external:#{fname}", "name" => fname, "external" => true }
      end
      [handler, filter_defs]
    else
      handler = route["handler_id"] ? @store.def_by_id(route["handler_id"])
                                    : resolve_ref({ "name" => route["handler_name"], "recv" => route["handler_recv"], "module" => route["handler_module"] }, route["file"])
      file = route["file"] || handler&.dig("file")
      # file-wide filters (Sinatra `before`, Flask before_request, app.use(mw)): skip unknown libs like cors()
      file_wide = @filters.select { |f| f["scope_file"] && f["scope_file"] == file }.filter_map { |f| resolve_ref(f, file) }
      # per-route middleware (Express args, NestJS guards): keep unknown ones as visible external nodes
      per_route = (route["middleware"] || []).map do |m|
        resolve_ref(m, file) || { "id" => "external:#{m['name']}", "name" => m["name"], "owner" => m["recv"], "external" => true }
      end
      [handler, file_wide + per_route]
    end
  end

  # {def_id} or {name, recv} -> a def (prefer same file, then a plain function, then anything)
  def resolve_ref(ref, near_file)
    return @store.def_by_id(ref["def_id"]) if ref["def_id"]
    return nil unless ref["name"]
    cands = defs_in(ref["name"], lang_of(near_file))
    # JS: the name was required/imported from a known file -> take the definition there
    hit = ref["module"] && cands.find { |d| d["file"] == ref["module"] }
    return hit if hit
    cands = cands.select { |d| same_class?(d["owner"], ref["recv"]) } if ref["recv"]
    cands.find { |d| d["file"] == near_file } || cands.find { |d| d["owner"].nil? } || cands.first
  end

  def same_class?(a, b) = a && b && (a == b || a.end_with?("::#{b}") || b.end_with?("::#{a}"))

  # ── call resolution: call {name, recv} inside caller def → [target defs] ──
  def resolve(call, caller)
    # the indexer already knows the target (a DRF viewset's hooks, found on its own class chain)
    return [[@store.def_by_id(call["def_id"])].compact, "call"] if call["def_id"]
    name, recv = call["name"], call["recv"]
    lang = lang_of(caller["file"])

    if recv&.match?(/\A[A-Z]/) # Constant receiver: Post.find, User.objects.get, new OrderRepo() ...
      ctor = %w[new initialize constructor __init__].include?(name)
      name = "initialize" if name == "new"
      chain = ancestors(recv, lang)
      targets = defs_in(name, lang).select { |d| chain.include?(class_of(d)) }
      return [targets, "call"] unless targets.empty?
      return [[], nil] if ctor || STDLIB.include?(recv.split("::").first)
      # Not defined in the app (an ORM finder like Post.find / Invoice.findById): keep as a leaf,
      # pointing at the model's file when the class is in the app — the key signal for IDOR.
      cls = find_class(recv, lang)
      return [[{ "id" => "model:#{recv}.#{name}", "name" => name, "owner" => plain(cls) || recv,
                 "file" => cls && @classes[cls]["file"], "leaf" => true }], "model_call"]
    end

    cands = defs_in(name, lang)
    return [[], nil] if cands.empty?

    if recv.nil? || recv == "self" # implicit self: same class, then ancestors, then same file
      chain = ancestors(caller["owner"], lang)
      mine = chain.lazy.map { |c| cands.select { |d| class_of(d) == c } }.find(&:any?)
      return [mine, "call"] if mine
      same_file = cands.select { |d| d["file"] == caller["file"] }
      return [same_file, "call"] if same_file.any?
    end

    return [[], nil] if recv && NOISY.include?(name)
    # `@post.update(...)`: a call on some other object is not a call on our own class.
    if recv == "expr"
      own = ancestors(caller["owner"], lang)
      cands = cands.reject { |d| own.include?(class_of(d)) }
      return [[], nil] if cands.empty?
    end
    return [cands, "call"] if cands.size == 1
    return [[], "too_many:#{cands.size}"] if cands.size > MAX_FANOUT

    picked = llm_pick(call, caller, cands)
    picked ? [picked, "llm"] : [cands, "ambiguous"]
  end

  # Only with --llm-resolve: ask the LLM which of the same-named candidates the call really hits.
  def llm_pick(call, caller, cands)
    return nil unless @llm
    @llm_cache[[caller["id"], call["name"]]] ||= begin
      lines = File.readlines(File.join(@repo, caller["file"]))[(caller["start"] - 1)...caller["end"]].join
      prompt = <<~P
        In this code, which definitions can the call `#{[call['recv'], call['name']].compact.join('.')}` resolve to?
        Caller (#{caller['file']}):
        ```
        #{lines[0, 6000]}
        ```
        Candidates:
        #{cands.map { |d| "- #{d['id']} (class #{d['owner'] || '-'})" }.join("\n")}
        Reply ONLY with a JSON array of the candidate ids that are plausible.
      P
      ids = Array(LLM.extract_json(LLM.ask(prompt, max_tokens: 300)))
      log(:llm, "#{caller['name']} -> #{call['name']}: #{ids.size}/#{cands.size} candidates kept")
      cands.select { |d| ids.include?(d["id"]) }
    rescue StandardError => e
      log(:llm, "failed (#{e.class}): following all candidates")
      nil
    end
  end

  # ── build the tree for one route ──
  def trace(route)
    handler, filter_defs = entry_for(route)
    @seen = Set.new
    @files = Set.new
    @via = {}
    @model_calls = Set.new
    @externals = Set.new
    @unresolved = []
    @own = Set.new # methods in the handler's own call tree (not only reached from filters/middleware)
    roots = filter_defs.map { |f| node(f, "before_filter", 1, []) }
    @in_handler = true
    roots << (handler ? node(handler, "handler", 1, []) : { "label" => "(handler not found)", "via" => "handler" })
    @in_handler = false
    result = { "route" => "#{route['verb']} #{route['path']}", "framework" => route["framework"],
               "handler" => handler && label(handler), "input" => input_kinds(route, handler),
               "files" => @files.to_a.sort, "methods" => @seen.to_a, "model_calls" => @model_calls.to_a,
               "external" => @externals.to_a,
               "unresolved" => @unresolved.uniq, "tree" => roots }
    if @with_source
      # the body of every method reached, in the order it was first visited ...
      result["sources"] = @seen.map { |id| source_of(@store.def_by_id(id)).merge("via" => @via[id]) }
      # ... and the same code as one text, ready to hand to an LLM
      result["source_text"] = source_text(result)
    end
    result
  end

  # Which dynamic parameters this route accepts (empty = none -> trimmed): a path parameter, a request body,
  # handler arguments outside the path (query parameters in Flask/FastAPI), or request input read by the
  # handler's own code. Input read only by shared filters/middleware (e.g. an auth check reading a token)
  # doesn't count: it isn't a parameter of this route.
  def input_kinds(route, handler)
    names = route["path"].scan(/:(\w+)|\{(\w+)\}|<(?:\w+:)?(\w+)>/).flatten.compact
    kinds = []
    kinds << "path" if names.any?
    kinds << "body" if %w[POST PUT PATCH].include?(route["verb"])
    kinds << "query" if ((handler&.dig("params") || []) - names).any? # Flask/FastAPI handler args not in the path
    kinds << "request_read" if @own.any? { |id| (d = @store.def_by_id(id)) && source_of(d)["code"].match?(INPUT_CODE) }
    kinds
  end

  def source_text(t)
    head = ["Route: #{t['route']}  (#{t['framework']})", "Handler: #{t['handler'] || '(not found)'}",
            "Input: #{t['input'].join(', ')}"]
    head << "External filters/middleware (library code, not shown): #{t['external'].join(', ')}" if t["external"].any?
    head << "Data-access calls (defined outside the app code): #{t['model_calls'].join(', ')}" if t["model_calls"].any?
    blocks = t["sources"].map do |s|
      "### [#{s['via']}] #{s['label']} — #{s['file']}:#{s['lines']}\n```\n#{s['code'].chomp}\n```"
    end
    (head + [""] + blocks).join("\n") + "\n"
  end

  def label(d) = [d["owner"], d["name"]].compact.join(d["owner"]&.match?(/\A[A-Z]/) && !d["leaf"] ? "#" : ".")

  def node(d, via, depth, path)
    n = { "label" => label(d), "via" => via }
    n["file"] = "#{d['file']}:#{d['start']}-#{d['end']}" if d["file"] && d["start"]
    n["file"] ||= d["file"] if d["file"]
    @files << d["file"] if d["file"]
    if d["external"]
      @externals << "#{n['label']} [#{via}]"
      return n.merge("external" => true)
    end
    if d["leaf"]
      @model_calls << n["label"]
      return n.merge("leaf" => true)
    end
    @own << d["id"] if @in_handler
    return n.merge("cycle" => true) if path.include?(d["id"])
    return n.merge("seen" => true) if @seen.include?(d["id"]) # already expanded in this route
    @seen << d["id"]
    @via[d["id"]] = via
    return n.merge("truncated" => true) if depth >= @depth

    kids = []
    d["calls"].each do |call|
      targets, how = resolve(call, d)
      @unresolved << "#{d['name']} -> #{call['name']} (#{how})" if how&.start_with?("too_many")
      targets.each { |t| kids << node(t, how, depth + 1, path + [d["id"]]) }
    end
    kids.empty? ? n : n.merge("children" => kids)
  end
end

# ─────────────────────────── 4. OUTPUT helpers ───────────────────────────

def tree_text(nodes, indent = 1)
  nodes.flat_map do |n|
    tags = %w[cycle seen truncated leaf external].select { |t| n[t] }
    line = "#{'  ' * indent}#{n['label']}  [#{n['via']}]  #{n['file']}#{tags.empty? ? '' : "  (#{tags.join(', ')})"}"
    [line] + tree_text(n["children"] || [], indent + 1)
  end
end

# ─────────────────────────── main ───────────────────────────

if $PROGRAM_NAME == __FILE__
  opts = { out: "trace.json", depth: 6, route: nil, source: false, llm: false }
  OptionParser.new do |o|
    o.banner = "usage: ruby route_tracer.rb REPO [options]"
    o.on("--out FILE", "output JSON (a .txt tree is written next to it)") { |v| opts[:out] = v }
    o.on("--depth N", Integer, "max call depth (default 6)") { |v| opts[:depth] = v }
    o.on("--route TEXT", "only trace routes whose 'VERB /path' contains TEXT") { |v| opts[:route] = v }
    o.on("--with-source", "include the code of every reached method (sources + source_text)") { opts[:source] = true }
    o.on("--all-routes", "keep routes that take no input too") { opts[:all] = true }
    o.on("--llm-resolve", "let an LLM pick among ambiguous call targets (off by default)") { opts[:llm] = true }
  end.parse!
  repo = File.expand_path(ARGV.fetch(0) { abort "usage: ruby route_tracer.rb REPO [--out trace.json]" })
  if opts[:llm]
    LLM.load_dotenv
    abort "[llm] --llm-resolve needs a key: #{LLM.describe}" unless LLM.available?
    log(:llm, "#{LLM.describe} (used only to pick among ambiguous call targets)")
  else
    log(:llm, "off -> ambiguous calls follow all candidates (--llm-resolve to change)")
  end

  # 1. INDEX
  # which files: source_files.rb (skips tests, vendored and browser code); sorted, since glob order depends on the
  # filesystem and the same code should always trace the same way
  files = SourceFiles.list(repo).sort
  # Remix / React Router file routes: <pkg>/app/routes/ where <pkg>/package.json depends on Remix
  remix_dirs = files.grep(JS_EXT).filter_map { |f| f[%r{\A(.*/)?app/routes/}] }.uniq.select do |d|
    File.read(File.join(repo, d.delete_suffix("app/routes/"), "package.json")).match?(REMIX_DEP)
  rescue Errno::ENOENT
    false
  end
  # Drop unit tests (foo.test.ts), except a Remix route that happens to be named like one (projects.$ref.test.ts)
  files.reject! { |f| f.match?(TEST_FILE) && remix_dirs.none? { |d| f.start_with?(d) && !f.delete_prefix(d).include?("/") } }
  rb_files = files.select { |f| f.end_with?(".rb") }
  py_files = files.select { |f| f.end_with?(".py") }
  js_files = files.grep(JS_EXT)
  log(:index, "#{rb_files.size} Ruby + #{py_files.size} Python + #{js_files.size} JS/TS files in #{repo}")

  rb = RubyIndexer.new
  rb_files.each { |f| rb.index(f, File.read(File.join(repo, f))) }
  py = index_python(py_files.map { |f| [File.join(repo, f), f] })
  log(:index, "Remix file routes in #{remix_dirs.join(', ')}") if remix_dirs.any?
  js = index_js(js_files.map { |f| [File.join(repo, f), f] }, remix_dirs)

  defs = rb.defs + py["defs"] + js["defs"]
  classes = { "rb" => rb.classes, "py" => py["classes"], "js" => js["classes"] }
              .flat_map { |lang, cs| cs.map { |name, info| ["#{lang}:#{name}", info] } }.to_h
  filters = rb.filters + py["filters"] + js["filters"]
  log(:index, "#{defs.size} methods/functions, #{classes.size} classes/modules, #{filters.size} filters")

  store = Store.open(repo)
  store.insert(:defs, defs)

  # 2. ROUTES
  routes = rb.routes + py["routes"] + js["routes"]
  rb_files.select { |f| f.match?(%r{\Aconfig/routes(\.rb|/)}) }.each do |f|
    routes.concat(RailsRoutes.parse(File.read(File.join(repo, f))))
  end
  # Django class-based views: one route per HTTP method defined on the class
  routes = routes.flat_map do |r|
    next [r] unless r["handler_class"]
    %w[get post put patch delete].filter_map do |m|
      d = store.defs_named(m).find { |x| x["owner"] == r["handler_class"] }
      d && r.merge("verb" => m.upcase, "handler_id" => d["id"]).tap { |h| h.delete("handler_class") }
    end
  end
  routes.select! { |r| "#{r['verb']} #{r['path']}".include?(opts[:route]) } if opts[:route]
  log(:routes, "#{routes.size} routes (#{routes.map { |r| r['framework'] }.tally.map { |k, v| "#{k}: #{v}" }.join(', ')})")
  store.insert(:routes, routes)

  # 3. TRACE
  tracer = Tracer.new(store, classes, filters, repo, opts[:depth], with_source: opts[:source], llm: opts[:llm])
  # `resources` declares all 7 REST routes; the app 404s on actions the controller doesn't define
  # (unless a view template renders implicitly), so drop those
  ghosts = routes.select { |r| r["framework"] == "rails" && !tracer.rails_action(r) && !tracer.rails_view?(r) }
  if ghosts.any?
    routes -= ghosts
    log(:routes, "dropped #{ghosts.size} Rails routes whose controller action doesn't exist")
  end
  traces = routes.map do |r|
    t0 = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    t = { "repo" => repo }.merge(tracer.trace(r))
    # this route's own trace (its call tree and code); the indexing before it is shared by all routes
    t["trace_seconds"] = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t0).round(3)
    log(:trace, "#{t['route'].ljust(40)} -> #{t['handler'] || '?'}: #{t['methods'].size} methods, " \
                "#{t['files'].size} files, input: #{t['input'].empty? ? 'none' : t['input'].join('+')} (#{t['trace_seconds']}s)")
    t
  end

  # Every route found, with what happens to it below, for trace.routes.tsv
  where = ->(r, t) { r["file"] || (r["controller"] && "#{r['controller']}##{r['action']}") || t&.dig("tree", -1, "file").to_s.sub(/:[\d-]+\z/, "") }
  listing = ghosts.map { |r| ["dropped: no controller action", r, nil] } +
            routes.zip(traces).map { |r, t| [t["input"].empty? ? (opts[:all] ? "kept (no input)" : "dropped: no input") : "kept", r, t] }

  # 4. TRIM: only routes that take input can have BOLA/IDOR
  unless opts[:all]
    dropped = traces.select { |t| t["input"].empty? }
    traces -= dropped
    log(:trim, "kept #{traces.size} routes with input, dropped #{dropped.size}: #{dropped.map { |t| t['route'] }.join(', ')}")
  end
  store.insert(:traces, traces.map(&:dup))

  # 5. OUTPUT
  File.write(opts[:out], JSON.pretty_generate(traces))
  txt = opts[:out].sub(/\.json\z/, "") + ".txt"
  File.write(txt, traces.map { |t| (["#{t['route']}  ->  #{t['handler']}"] + tree_text(t["tree"])).join("\n") }.join("\n\n") + "\n")
  tsv = opts[:out].sub(/\.json\z/, "") + ".routes.tsv"
  rows = listing.map do |status, r, t|
    [status, r["verb"], r["path"], r["framework"], where.(r, t), t&.dig("handler"), t ? t["input"].join("+") : ""]
  end
  File.write(tsv, ([%w[status verb path framework file handler input]] + rows.sort_by { |row| [row[2], row[1], row[0]] })
                    .map { |row| row.map { |c| c.to_s.tr("\t\n", "  ") }.join("\t") }.join("\n") + "\n")
  log(:done, "wrote #{opts[:out]}, #{txt} and #{tsv} (#{listing.size} routes found: " \
             "#{listing.map(&:first).tally.map { |k, v| "#{v} #{k}" }.join(', ')})")
end
