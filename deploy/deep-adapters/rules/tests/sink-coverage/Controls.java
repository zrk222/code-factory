import java.io.File;
import java.io.ObjectInputStream;
import java.io.InputStream;
import java.sql.Statement;
import javax.script.ScriptEngine;
import javax.servlet.http.HttpServletResponse;
import org.apache.http.conn.ssl.NoopHostnameVerifier;

class Controls {
  File doc(String name) {
    // ruleid: java.sink-param-to-path
    return new File("/srv/docs", name);
  }

  File fixed() {
    // ok: java.sink-param-to-path
    return new File("/srv/docs/index.html");
  }

  Process run(String tool) throws Exception {
    // ruleid: java.sink-param-to-command
    return Runtime.getRuntime().exec(tool);
  }

  Object calc(ScriptEngine engine, String expression) throws Exception {
    // ruleid: java.sink-dynamic-code
    return engine.eval(expression);
  }

  Class<?> fixedType() throws Exception {
    // ok: java.sink-dynamic-code
    return Class.forName("java.lang.String");
  }

  Object restore(InputStream in) throws Exception {
    // ruleid: java.sink-unsafe-deserialization
    ObjectInputStream stream = new ObjectInputStream(in);
    return stream.readObject();
  }

  void find(Statement statement, String owner) throws Exception {
    // ruleid: java.sink-sql-text
    statement.executeQuery("SELECT * FROM items WHERE owner = '" + owner + "'");
  }

  void show(HttpServletResponse response, String label) throws Exception {
    // ruleid: java.sink-html-output
    response.getWriter().write(label);
  }

  Object verifier() {
    // ruleid: java.sink-tls-verification-off
    return NoopHostnameVerifier.INSTANCE;
  }

  String unpack(java.util.zip.ZipEntry entry, String dest) {
    // ruleid: lead.archive-entry-name
    return dest + File.separator + entry.getName();
  }
}
