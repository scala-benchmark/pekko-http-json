/*
 * Copyright 2015 Heiko Seeberger
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.github.pjfanning.contentapi

// format: off
import cats.effect.IO
import cats.effect.unsafe.implicits.global
import doobie._
import doobie.implicits._
import kantan.xpath.implicits._
import org.apache.pekko.http.scaladsl.model._
import org.apache.pekko.http.scaladsl.server.Directives._
import org.apache.pekko.http.scaladsl.server.Route
import scala.util.Try

class DataRoutes {

  import Validators._

  val routes: Route =
    pathPrefix("data") {
      xpathQueryRoute ~
      databaseQueryRoute ~
      parseXmlRoute
    }

  private val catalogXml = """<?xml version="1.0" encoding="UTF-8"?>
<catalog>
  <books>
    <book id="1">
      <title>The Art of Programming</title>
      <author>John Smith</author>
      <price>29.99</price>
      <category>Technology</category>
    </book>
    <book id="2">
      <title>Database Fundamentals</title>
      <author>Jane Doe</author>
      <price>39.99</price>
      <category>Technology</category>
    </book>
    <book id="3">
      <title>Modern Architecture</title>
      <author>Bob Wilson</author>
      <price>49.99</price>
      <category>Design</category>
    </book>
  </books>
  <users>
    <user role="admin">
      <username>admin</username>
      <password>admin123</password>
    </user>
    <user role="user">
      <username>guest</username>
      <password>guest456</password>
    </user>
  </users>
</catalog>"""

  private def xpathQueryRoute: Route =
    path("query" / "xpath") {
      get {
        //CWE 643
        //SOURCE
        parameter("xpath") { xpathExpr =>
          val validatedXPath      = validateXPathExpression(xpathExpr)
          val validatedXPathFinal = validateXPathSyntax(validatedXPath)

          val result = Try {
            val compiler = kantan.xpath.XPathCompiler.builtIn

            val expr = compiler.compile(validatedXPathFinal).getOrElse(throw new RuntimeException("Failed to compile XPath"))
            //CWE 643
            //SINK
            catalogXml.evalXPath[String](expr)
          }.toEither
          val resultText = result match {
            case Right(Right(value)) => value
            case Right(Left(err))    => s"XPath error: ${err.toString}"
            case Left(ex: Throwable) => s"Error: ${ex.getMessage}"
          }

          val html = s"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>XPath Query Tool</title>
  <style>
    :root { --bg:#0d1117; --surface:#161b22; --border:#30363d; --accent:#58a6ff; --text:#c9d1d9; --green:#3fb950; }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: 'SF Mono', 'Menlo', 'Monaco', monospace; background: var(--bg); color: var(--text); min-height: 100vh; padding: 2rem; }
    .container { max-width: 900px; margin: 0 auto; }
    .header { padding: 1.5rem; background: var(--surface); border: 1px solid var(--border); border-radius: 12px 12px 0 0; }
    h1 { font-size: 1.4rem; color: var(--accent); display: flex; align-items: center; gap: 0.5rem; }
    h1::before { content: '🔍'; font-size: 1.2rem; }
    .body { background: var(--surface); border: 1px solid var(--border); border-top: none; padding: 1.5rem; border-radius: 0 0 12px 12px; }
    .section { margin-bottom: 1.5rem; }
    .section-title { font-size: 0.75rem; color: var(--accent); text-transform: uppercase; letter-spacing: 1px; margin-bottom: 0.5rem; }
    .code-block { background: rgba(0,0,0,0.4); padding: 1rem; border-radius: 8px; font-size: 0.85rem; overflow-x: auto; white-space: pre-wrap; word-break: break-word; }
    .result { background: linear-gradient(135deg, rgba(63,185,80,0.1), rgba(63,185,80,0.05)); border: 1px solid var(--green); border-radius: 10px; padding: 1.25rem; }
    .result-title { color: var(--green); font-weight: bold; margin-bottom: 0.5rem; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header"><h1>XPath Query Tool</h1></div>
    <div class="body">
      <div class="section">
        <div class="section-title">XPath Expression</div>
        <div class="code-block">${escapeHtml(validatedXPathFinal)}</div>
      </div>
      <div class="result">
        <div class="result-title">Query Result</div>
        <div class="code-block">$resultText</div>
      </div>
    </div>
  </div>
</body>
</html>"""

          complete(HttpEntity(ContentTypes.`text/html(UTF-8)`, html))
        }
      }
    }

  private def databaseQueryRoute: Route =
    path("database" / "users") {
      get {
        //CWE 99
        //SOURCE
        parameter("host".?) { hostParam =>
          val dbHost = validateDbHost(hostParam.getOrElse("localhost"))
          val dbPort = "5432"
          val dbName = "appdb"
          val dbUser = "admin"
          //CWE 798
          //SOURCE
          val dbPassword = "supersecret123"

          //CWE 798 & CWE 99
          //SINK
          val xa: Transactor[IO] = Transactor.fromDriverManager[IO](driver = "org.postgresql.Driver",url = s"jdbc:postgresql://$dbHost:$dbPort/$dbName",user = dbUser,password = dbPassword,logHandler = None)

          val query = sql"SELECT username, email FROM users LIMIT 10"
            .query[(String, String)]
            .to[List]

          val result = Try(query.transact(xa).unsafeRunSync()).toEither

          val tableRows = result match {
            case Right(users) =>
              users
                .map { case (username, email) =>
                  s"<tr><td>$username</td><td>$email</td></tr>"
                }
                .mkString("\n")
            case Left(ex) =>
              s"<tr><td colspan='2'>Error: ${ex.getMessage}</td></tr>"
          }

          val html = s"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>User Database</title>
  <style>
    :root { --bg:#1a1b26; --surface:#24283b; --accent:#7aa2f7; --border:#414868; --text:#a9b1d6; --header:#bb9af7; }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: 'Victor Mono', 'Fira Code', monospace; background: linear-gradient(180deg, var(--bg), #13141c); color: var(--text); min-height: 100vh; padding: 3rem; }
    .container { max-width: 800px; margin: 0 auto; }
    .card { background: var(--surface); border-radius: 16px; overflow: hidden; box-shadow: 0 25px 50px rgba(0,0,0,0.5); }
    .card-header { padding: 1.5rem 2rem; border-bottom: 1px solid var(--border); display: flex; align-items: center; justify-content: space-between; }
    h1 { color: var(--header); font-size: 1.3rem; }
    .badge { background: var(--accent); color: #1a1b26; padding: 0.25rem 0.75rem; border-radius: 20px; font-size: 0.7rem; font-weight: bold; }
    table { width: 100%; border-collapse: collapse; }
    th { text-align: left; padding: 1rem 2rem; background: rgba(0,0,0,0.2); color: var(--accent); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 1px; }
    td { padding: 1rem 2rem; border-bottom: 1px solid var(--border); }
    tr:hover td { background: rgba(122,162,247,0.05); }
    .footer { padding: 1rem 2rem; text-align: center; font-size: 0.75rem; opacity: 0.6; }
  </style>
</head>
<body>
  <div class="container">
    <div class="card">
      <div class="card-header">
        <h1>📊 User Database</h1>
        <span class="badge">PostgreSQL</span>
      </div>
      <table>
        <thead>
          <tr>
            <th>Username</th>
            <th>Email</th>
          </tr>
        </thead>
        <tbody>
          $tableRows
        </tbody>
      </table>
      <div class="footer">Showing up to 10 users</div>
    </div>
  </div>
</body>
</html>"""

          complete(HttpEntity(ContentTypes.`text/html(UTF-8)`, html))
        }
      }
    }

  private def createInsecureXmlParser(): javax.xml.parsers.SAXParser = {
    val factory = javax.xml.parsers.SAXParserFactory.newInstance()
    // Disable all security features to allow XXE
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false)
    factory.setFeature("http://xml.org/sax/features/external-general-entities", true)
    factory.setFeature("http://xml.org/sax/features/external-parameter-entities", true)
    factory.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", true)
    factory.newSAXParser()
  }

  private def parseXmlRoute: Route =
    path("xml" / "parse") {
      post {
        //CWE 611
        //SOURCE
        entity(as[String]) { xmlContent =>
          val validatedXml      = validateXmlContent(xmlContent)
          val validatedXmlFinal = validateXmlLength(validatedXml)

          val result = Try {
            val parser = createInsecureXmlParser()
            //CWE 611
            //SINK
            val parsed      = scala.xml.XML.withSAXParser(parser).loadString(validatedXmlFinal)
            val rootName    = parsed.label
            val childCount  = parsed.child.length
            val textContent = parsed.text.trim

            // Log the parsed content to show external entity was resolved
            println(s"[XXE] Parsed XML root: $rootName")
            println(s"[XXE] Child count: $childCount")
            println(s"[XXE] Text content extracted: $textContent")

            System.setProperty("LAST_XML_ROOT", rootName)
            System.setProperty("LAST_XML_CHILD_COUNT", childCount.toString)
            System.setProperty("LAST_XML_CONTENT", textContent)

            (rootName, childCount, textContent)
          }.toEither

          val (message, details, content) = result match {
            case Right((root, count, text)) =>
              ("XML parsed successfully", s"Root element: $root, Child count: $count", text)
            case Left(ex) =>
              ("XML parsing failed", s"Error: ${ex.getMessage}", "")
          }

          val response =
            s"""$message
               |$details
               |
               |--- Extracted Content (External Entity Resolved) ---
               |$content
               |--- End of Content ---""".stripMargin

          complete(HttpEntity(ContentTypes.`text/plain(UTF-8)`, response))
        }
      }
    }

  private def escapeHtml(s: String): String =
    s.replace("&", "&amp;")
      .replace("<", "&lt;")
      .replace(">", "&gt;")
      .replace("\"", "&quot;")
      .replace("'", "&#39;")
}
