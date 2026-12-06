using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.Serialization.Formatters.Binary;
using Microsoft.AspNetCore.Html;

class Controls {
  string Doc(string name) {
    // ruleid: csharp.sink-path
    return File.ReadAllText(Path.Combine("/srv/docs", name));
  }

  string Fixed() {
    // ok: csharp.sink-path
    return File.ReadAllText("/srv/docs/index.html");
  }

  void Run(string tool) {
    // ruleid: csharp.sink-command
    Process.Start(tool);
  }

  object Restore() {
    // ruleid: csharp.sink-deserialization
    var formatter = new BinaryFormatter();
    return formatter;
  }

  Type Resolve(string name) {
    // ruleid: csharp.sink-dynamic-type
    return Type.GetType(name);
  }

  HtmlString Badge(string label) {
    // ruleid: csharp.sink-html-output
    return new HtmlString(label);
  }

  void Find(System.Data.SqlClient.SqlCommand cmd, string owner) {
    // ruleid: csharp.sink-sql-text
    cmd.CommandText = "SELECT * FROM items WHERE owner = '" + owner;
  }

  void Trust() {
    // ruleid: csharp.sink-tls-verification-off
    ServicePointManager.ServerCertificateValidationCallback = (a, b, c, d) => true;
  }
}
