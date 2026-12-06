require "yaml"
require "openssl"

def read_doc(name)
  # ruleid: ruby.sink-param-to-path
  File.read(File.join("/srv/docs", name))
end

def read_safe(name)
  # ok: ruby.sink-param-to-path
  File.read(File.join("/srv/docs", File.basename(name)))
end

def run(tool)
  # ruleid: ruby.sink-param-to-command
  system("convert #{tool}")
end

def call(model, action)
  # ruleid: ruby.sink-dynamic-code
  model.send(action)
  # ok: ruby.sink-dynamic-code
  model.send(:reload)
end

def restore(blob)
  # ruleid: ruby.sink-unsafe-deserialization
  Marshal.load(blob)
end

def find(owner)
  # ruleid: ruby.sink-sql-text
  Item.where("owner = '#{owner}'")
end

def badge(label)
  # ruleid: ruby.sink-html-output
  label.html_safe
end

def client(http)
  # ruleid: ruby.sink-tls-verification-off
  http.verify_mode = OpenSSL::SSL::VERIFY_NONE
end
