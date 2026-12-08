# source_files.rb — which files of a repo route_tracer.rb reads. web/web.rb uses the same rules to keep only those
# files of a downloaded repo, and to limit a scan by the size of its code rather than of the whole repo.

module SourceFiles
  EXTS = %w[rb py js jsx mjs cjs ts tsx].freeze
  SKIP_DIRS = %w[.git node_modules vendor venv .venv env tmp log spec test tests __tests__ e2e __mocks__
                 __pycache__ site-packages dist build coverage .next
                 frontend client public static assets].freeze # browser code isn't server routes

  # The code files the tracer indexes, as paths relative to the repo (foo.test.ts included: the tracer drops those
  # itself unless they're Remix routes).
  def self.list(repo) = Dir.glob("**/*.{#{EXTS.join(',')}}", base: repo).select { |f| code?(f) }

  # Would the tracer index this file (path relative to the repo)? Hidden files and folders are left out, as
  # Dir.glob leaves them out.
  def self.code?(rel)
    parts = rel.split("/")
    EXTS.include?(File.extname(rel).delete_prefix(".")) && !rel.end_with?(".d.ts", ".min.js") &&
      parts.none? { |p| p.start_with?(".") || SKIP_DIRS.include?(p) }
  end

  # Does the tracer need this file? Its code, plus the other files it opens: a package.json (does an app/routes/
  # folder use Remix?) and Rails view templates (does an action without a method still render?).
  def self.needed?(rel)
    return true if code?(rel)
    parts = rel.split("/")
    return false if parts.any? { |p| p.start_with?(".") || SKIP_DIRS.include?(p) }
    parts.last == "package.json" || rel.start_with?("app/views/")
  end

  # Size of the code the tracer indexes, in bytes.
  def self.bytes(repo) = list(repo).sum { |f| File.size?(File.join(repo, f)) || 0 }
end
