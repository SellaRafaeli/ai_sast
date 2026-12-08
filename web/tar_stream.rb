# tar_stream.rb — unpack a .tar.gz as it downloads, writing only the files we want.
#
#   tar = TarStream.new(dir) { |path, size| wanted?(path) }   # path is relative to the archive's top folder
#   response.read_body { |chunk| tar << chunk }
#   tar.finish
#
# The archive is never stored, and skipped files never touch the disk, so a big repo whose code is small
# needs little disk. Reads the tar formats GitHub, GitLab and Bitbucket serve: ustar (with its name prefix),
# pax headers (long names, and git's "comment=<commit>" global header) and GNU long names. Only regular files
# are written: no links, devices or folders of their own, nothing outside `dir`.

require "zlib"
require "fileutils"

class TarStream
  # The archive's single top folder ("owner-repo-<sha>"), the commit a git-made archive records, and the
  # bytes and count of the files written.
  attr_reader :top, :commit, :kept_bytes, :kept_files

  def initialize(dir, &want)
    @dir, @want = File.expand_path(dir), want
    @gunzip = Zlib::Inflate.new(Zlib::MAX_WBITS + 32) # +32: read the gzip header
    @buf, @pos = String.new(encoding: Encoding::BINARY), 0
    @state = :header
    @kept_bytes = @kept_files = 0
  end

  # Feed the next piece of the .tar.gz.
  def <<(gz)
    feed(@gunzip.inflate(gz))
    self
  rescue Zlib::Error => e
    raise "the repo archive isn't a valid .tar.gz (#{e.message})"
  end

  # Call after the last piece: fails when the archive was cut short.
  def finish
    feed(@gunzip.finish)
    @gunzip.close
    raise "the repo archive ended early" unless @state == :header && @buf.bytesize == @pos
  rescue Zlib::Error
    raise "the repo archive ended early"
  end

  private

  def feed(data)
    @buf << data
    while (avail = @buf.bytesize - @pos).positive?
      case @state
      when :header
        break if avail < 512
        header = @buf.byteslice(@pos, 512)
        @pos += 512
        start_entry(header)
      when :data
        n = [avail, @left].min
        piece = @buf.byteslice(@pos, n)
        @pos += n
        @left -= n
        @meta ? @meta << piece : @out&.write(piece)
        end_entry if @left.zero?
      when :pad
        n = [avail, @pad].min
        @pos += n
        @pad -= n
        @state = :header if @pad.zero?
      end
    end
    @buf = @buf.byteslice(@pos..) # keep only what's left over
    @pos = 0
  end

  def start_entry(h)
    return if h.count("\0") == 512 # the end-of-archive blocks
    @left = size_field(h.byteslice(124, 12))
    @pad = -@left % 512
    type = h.byteslice(156, 1)
    @meta = @out = nil
    if %w[x g L].include?(type) # pax header (this entry / all entries) or GNU long name: read it into memory
      @meta_type = type
      @meta = String.new(encoding: Encoding::BINARY)
    elsif ["0", "\0", "7"].include?(type) # a regular file
      open_file(entry_name(h), @left)
    end
    @next_name = nil unless @meta # a long name applies to the one entry after it
    @left.zero? ? end_entry : (@state = :data)
  end

  def end_entry
    @out&.close
    @out = nil
    read_meta if @meta
    @meta = nil
    @state = @pad.zero? ? :header : :pad
  end

  def entry_name(h)
    return @next_name if @next_name
    name = cstr(h.byteslice(0, 100))
    prefix = h.byteslice(257, 5) == "ustar" ? cstr(h.byteslice(345, 155)) : ""
    prefix.empty? ? name : "#{prefix}/#{name}"
  end

  def open_file(name, size)
    parts = name.split("/").reject { |p| p.empty? || p == "." }
    return if parts.size < 2 || parts.include?("..") || name.start_with?("/")
    @top ||= parts.first
    return unless parts.first == @top # one top folder, as git archives have
    rel = parts.drop(1).join("/")
    return unless @want.call(rel, size)
    path = File.join(@dir, rel)
    FileUtils.mkdir_p(File.dirname(path))
    @out = File.open(path, "wb")
    @kept_bytes += size
    @kept_files += 1
  end

  def read_meta
    if @meta_type == "L"
      @next_name = cstr(@meta)
      return
    end
    pos = 0
    while (m = @meta.byteslice(pos..).match(/\A(\d+) /)) # pax records: "<length> <key>=<value>\n"
      len = m[1].to_i
      break if len <= 0
      key, value = @meta.byteslice(pos + m[0].bytesize, len - m[0].bytesize).chomp("\n").split("=", 2)
      pos += len
      value = value.to_s.force_encoding(Encoding::UTF_8)
      if @meta_type == "x" && key == "path" then @next_name = value
      elsif @meta_type == "g" && key == "comment" then @commit = value[/\A[0-9a-f]{40}\z/]
      end
    end
  end

  def cstr(s) = s.split("\0", 2).first.to_s.force_encoding(Encoding::UTF_8)

  # Sizes are octal text, or base-256 (high bit set) past 8 GB.
  def size_field(f)
    return f.bytes.drop(1).reduce(f.getbyte(0) & 0x7f) { |n, b| (n << 8) | b } if f.getbyte(0) & 0x80 != 0
    cstr(f).strip.to_i(8)
  end
end
