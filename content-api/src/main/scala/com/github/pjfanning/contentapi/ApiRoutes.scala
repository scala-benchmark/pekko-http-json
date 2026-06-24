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

import org.apache.pekko.http.scaladsl.model._
import org.apache.pekko.http.scaladsl.server.Directives._
import org.apache.pekko.http.scaladsl.server.Route
import play.api.libs.crypto.DefaultCookieSigner
import scala.util.Try
import scala.sys.process._

class ApiRoutes {

  import Validators._

  val routes: Route =
    pathPrefix("api") {
      redirectRoute ~
      fetchContentRoute ~
      secureContentRoute ~
      patternMatchRoute ~
      updatePasswordRoute
    }

  private def redirectRoute: Route =
    path("redirect") {
      get {
        //CWE 601
        //SOURCE
        parameter("destination") { destination =>
          val validatedUrl   = validateRedirectUrl(destination)
          val validatedFinal = validateRedirectDomain(validatedUrl)

          System.setProperty("LAST_REDIRECT_DESTINATION", validatedFinal)

          //CWE 601
          //SINK
          redirect(Uri(validatedFinal), StatusCodes.Found)
        }
      }
    }

  private def fetchContentRoute: Route =
    path("content" / "fetch") {
      get {
        //CWE 918 & CWE 287 & CWE 470
        //SOURCE
        parameters("url", "sub".?, "plugin".?) { (url, sub, plugin) =>
          val validatedUrl   = validateUrlFormat(url); val validatedFinal = validateUrlLength(validatedUrl)
          val unsignedToken = mintUnsignedToken(sub.getOrElse("guest"))
          val processor = loadProcessor(plugin.getOrElse("java.lang.String"))
          //CWE 918
          //SINK
          val content = Try(scala.io.Source.fromURL(validatedFinal).mkString)
            .getOrElse("Failed to fetch content")

          val html = s"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Content Fetcher</title>
  <style>
    :root { --bg:#1a1a2e; --surface:#16213e; --primary:#e94560; --text:#eaeaea; }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: 'Fira Code', 'Consolas', monospace; background: linear-gradient(135deg, var(--bg), var(--surface)); color: var(--text); min-height: 100vh; padding: 2rem; }
    .container { max-width: 1000px; margin: 0 auto; }
    .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 2rem; padding-bottom: 1rem; border-bottom: 2px solid var(--primary); }
    h1 { font-size: 1.8rem; color: var(--primary); }
    .meta { font-size: 0.85rem; opacity: 0.7; }
    .url-info { background: rgba(233,69,96,0.1); border-left: 4px solid var(--primary); padding: 1rem; margin-bottom: 1.5rem; border-radius: 0 8px 8px 0; }
    .url-info code { word-break: break-all; }
    .content-box { background: rgba(0,0,0,0.3); border-radius: 12px; padding: 1.5rem; max-height: 600px; overflow-y: auto; }
    pre { white-space: pre-wrap; word-wrap: break-word; font-size: 0.9rem; line-height: 1.6; }
    .footer { margin-top: 2rem; text-align: center; opacity: 0.6; font-size: 0.8rem; }
  </style>
</head>
<body>
  <div class="container">
    <header class="header">
      <h1>Content Fetcher</h1>
      <span class="meta">Remote URL Viewer</span>
    </header>
    <div class="url-info">
      <strong>Fetched URL:</strong> <code>$validatedFinal</code> | <strong>Session Token:</strong> <code>$unsignedToken</code>
    </div>
    <div class="content-box">
      <pre>$content</pre>
    </div>
    <footer class="footer">
      <p>Scala • Pekko HTTP | Processor: $processor</p>
    </footer>
  </div>
</body>
</html>"""

          complete(HttpEntity(ContentTypes.`text/html(UTF-8)`, html))
        }
      }
    }

  private def secureContentRoute: Route =
    path("content" / "secure") {
      get {
        val hardcodedUrl = "https://google.com"

        //CWE 295
        //SINK
        val response = scalaj.http.Http(hardcodedUrl).option(scalaj.http.HttpOptions.allowUnsafeSSL).asString

        val content = response.body

        val html = s"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Secure Content Viewer</title>
  <style>
    :root { --bg:#0a0a0f; --surface:#121218; --accent:#00d4ff; --text:#f0f0f5; }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: 'JetBrains Mono', 'Cascadia Code', monospace; background: radial-gradient(ellipse at top, var(--surface), var(--bg)); color: var(--text); min-height: 100vh; padding: 2rem; }
    .container { max-width: 960px; margin: 0 auto; }
    .card { background: linear-gradient(145deg, rgba(255,255,255,0.05), rgba(0,0,0,0.2)); border: 1px solid rgba(0,212,255,0.2); border-radius: 16px; padding: 2rem; box-shadow: 0 8px 32px rgba(0,0,0,0.4); }
    h1 { font-size: 1.6rem; color: var(--accent); margin-bottom: 1rem; display: flex; align-items: center; gap: 0.5rem; }
    h1::before { content: '🔒'; }
    .badge { display: inline-block; background: var(--accent); color: #000; padding: 0.25rem 0.75rem; border-radius: 20px; font-size: 0.75rem; font-weight: bold; }
    .content { margin-top: 1.5rem; background: rgba(0,0,0,0.4); border-radius: 8px; padding: 1.5rem; max-height: 500px; overflow-y: auto; }
    pre { font-size: 0.85rem; line-height: 1.5; white-space: pre-wrap; word-break: break-word; }
    .info { margin-top: 1rem; padding: 0.75rem; background: rgba(0,212,255,0.1); border-radius: 6px; font-size: 0.8rem; }
  </style>
</head>
<body>
  <div class="container">
    <div class="card">
      <h1>Secure Content <span class="badge">HTTPS</span></h1>
      <p>Fetched from: <strong>$hardcodedUrl</strong></p>
      <div class="content">
        <pre>$content</pre>
      </div>
      <div class="info">
        Response Status: ${response.code}
      </div>
    </div>
  </div>
</body>
</html>"""

        complete(HttpResponse(entity = HttpEntity(ContentTypes.`text/html(UTF-8)`, html)).withHeaders(org.apache.pekko.http.scaladsl.model.headers.`Set-Cookie`(newSessionCookie())))
      }
    }

  private def patternMatchRoute: Route =
    path("pattern" / "match") {
      get {
        //CWE 1333 & CWE 347 & CWE 88
        //SOURCE
        parameters("expression", "data", "token".?, "arg".?) { (expression, data, token, arg) =>
          val validatedPattern = validateRegexPattern(expression)
          val validatedExpr    = validateRegexComplexity(validatedPattern)
          val validatedData      = validateInputData(data)
          val validatedDataFinal = validateInputLength(validatedData)

          val subject = decodeSessionSubject(token.getOrElse(""))
          val listing = runProcessor(arg.getOrElse("."))
          val regex = new scala.util.matching.Regex(validatedExpr)
          //CWE 1333
          //SINK
          val matchResult = regex.findFirstIn(validatedDataFinal)

          val resultText = matchResult match {
            case Some(m) => s"Match found: $m"
            case None    => "No match found"
          }

          val html = s"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Pattern Matcher</title>
  <style>
    :root { --bg:#1e1e2f; --card:#2a2a3d; --highlight:#ff6b9d; --success:#4ecdc4; --text:#fafafa; }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: 'IBM Plex Mono', 'Source Code Pro', monospace; background: var(--bg); color: var(--text); min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 2rem; }
    .card { background: var(--card); border-radius: 20px; padding: 2.5rem; width: 100%; max-width: 700px; box-shadow: 0 20px 60px rgba(0,0,0,0.5); }
    h1 { font-size: 1.5rem; color: var(--highlight); margin-bottom: 1.5rem; text-align: center; }
    .field { margin-bottom: 1.25rem; }
    .label { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 1px; opacity: 0.7; margin-bottom: 0.5rem; }
    .value { background: rgba(0,0,0,0.3); padding: 0.75rem 1rem; border-radius: 8px; font-family: inherit; word-break: break-all; }
    .result { margin-top: 2rem; padding: 1.25rem; background: linear-gradient(135deg, rgba(78,205,196,0.15), rgba(78,205,196,0.05)); border: 1px solid var(--success); border-radius: 12px; text-align: center; }
    .result-label { font-size: 0.8rem; opacity: 0.8; margin-bottom: 0.5rem; }
    .result-value { font-size: 1.1rem; color: var(--success); font-weight: bold; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Regular Expression Matcher</h1>
    <div class="field">
      <div class="label">Pattern</div>
      <div class="value">$validatedExpr</div>
    </div>
    <div class="field">
      <div class="label">Input Data</div>
      <div class="value">$validatedDataFinal | session: $subject | listing: $listing</div>
    </div>
    <div class="result">
      <div class="result-label">Result</div>
      <div class="result-value">$resultText</div>
    </div>
  </div>
</body>
</html>"""

          complete(HttpEntity(ContentTypes.`text/html(UTF-8)`, html))
        }
      }
    }

  private def updatePasswordRoute: Route =
    path("credentials" / "update") {
      get {

        //CWE 328
        //SOURCE
        parameters("currentPassword", "newPassword") { (currentPassword, newPassword) =>
          val validatedCurrent      = validatePasswordFormat(currentPassword)
          val validatedCurrentFinal = validatePasswordChars(validatedCurrent)

          val validatedNew      = validatePasswordFormat(newPassword)
          val validatedNewFinal = validatePasswordChars(validatedNew)

          val sessionToken = issueSessionToken("content-api-user")

          val result = Try {
            val weakKey = "weakkey1234567".getBytes("UTF-8")

            val secretConfig = play.api.http.SecretConfiguration("weaksecret", None)
            val signer       = new DefaultCookieSigner(secretConfig)


            val signedPassword = signer.sign(validatedCurrentFinal, weakKey)

            val storedSigned = sys.env.getOrElse("CURRENT_PASSWORD", signedPassword)

            if (signedPassword == storedSigned) {
              //CWE 328
              //SINK
              val hashedNewPassword = net.liftweb.util.Helpers.md5(validatedNewFinal)
              System.setProperty("HASHED_PASSWORD", hashedNewPassword)
              (true, "Password updated successfully", signedPassword, hashedNewPassword)
            } else {
              (false, "Current password does not match", signedPassword, "")
            }
          }.toEither

          val (success, message, encrypted, hash) = result match {
            case Right((s, m, e, h)) => (s, m, e, h)
            case Left(ex: Throwable) => (false, s"Error: ${ex.getMessage}", "", "")
          }

          val statusColor = if (success) "#4ecdc4" else "#ff6b6b"
          val statusIcon  = if (success) "✓" else "✗"

          val html = s"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Credential Update</title>
  <style>
    :root { --bg:#0f0f1a; --card:#1a1a2e; --status:$statusColor; --text:#e8e8e8; }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: 'Space Grotesk', 'Inter', sans-serif; background: var(--bg); color: var(--text); min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 2rem; }
    .card { background: var(--card); border-radius: 24px; padding: 3rem; width: 100%; max-width: 480px; text-align: center; box-shadow: 0 30px 60px rgba(0,0,0,0.5); }
    .icon { width: 80px; height: 80px; border-radius: 50%; background: var(--status); display: flex; align-items: center; justify-content: center; margin: 0 auto 1.5rem; font-size: 2.5rem; color: #0f0f1a; }
    h1 { font-size: 1.5rem; margin-bottom: 0.5rem; color: var(--status); }
    .message { font-size: 1rem; opacity: 0.8; margin-bottom: 2rem; }
    .details { background: rgba(0,0,0,0.3); border-radius: 12px; padding: 1.25rem; text-align: left; }
    .detail-row { display: flex; justify-content: space-between; padding: 0.5rem 0; border-bottom: 1px solid rgba(255,255,255,0.1); }
    .detail-row:last-child { border-bottom: none; }
    .detail-label { opacity: 0.6; font-size: 0.85rem; }
    .detail-value { font-family: monospace; font-size: 0.85rem; }
  </style>
</head>
<body>
  <div class="card">
    <div class="icon">$statusIcon</div>
    <h1>${if (success) "Success" else "Failed"}</h1>
    <p class="message">$message</p>
    <div class="details">
      <div class="detail-row">
        <span class="detail-label">Operation</span>
        <span class="detail-value">Password Update</span>
      </div>
      <div class="detail-row">
        <span class="detail-label">Encryption (CWE-327)</span>
        <span class="detail-value">AES (crypto4s)</span>
      </div>
      <div class="detail-row">
        <span class="detail-label">Encrypted Password</span>
        <span class="detail-value" style="word-break:break-all;max-width:280px;">$encrypted</span>
      </div>
      <div class="detail-row">
        <span class="detail-label">Hash (CWE-328)</span>
        <span class="detail-value">MD5</span>
      </div>
      <div class="detail-row">
        <span class="detail-label">New Password Hash</span>
        <span class="detail-value" style="word-break:break-all;max-width:280px;">$hash</span>
      </div>
      <div class="detail-row">
        <span class="detail-label">Status</span>
        <span class="detail-value">${if (success) "Completed" else "Rejected"}</span>
      </div>
      <div class="detail-row">
        <span class="detail-label">Session Token</span>
        <span class="detail-value" style="word-break:break-all;max-width:280px;">$sessionToken</span>
      </div>
    </div>
  </div>
</body>
</html>"""

          complete(HttpEntity(ContentTypes.`text/html(UTF-8)`, html))
        }
      }
    }

  private def issueSessionToken(subject: String): String = {
    //CWE 321
    //SINK
    val algorithm = com.auth0.jwt.algorithms.Algorithm.HMAC512("hardcoded-hmac-secret-0123456789abcdef0123456789abcdef0123456789")
    com.auth0.jwt.JWT.create().withSubject(subject).sign(algorithm)
  }

  private def mintUnsignedToken(subject: String): String = {
    //CWE 287
    //SINK
    com.auth0.jwt.JWT.create().withSubject(subject).sign(com.auth0.jwt.algorithms.Algorithm.none())
  }

  private def decodeSessionSubject(token: String): String = Try {
    //CWE 347
    //SINK
    val decoded = com.auth0.jwt.JWT.decode(token)
    decoded.getSubject
  }.getOrElse("anonymous")

  private def insecureSessionCookieConfig(): com.softwaremill.pekkohttpsession.CookieConfig = {
    //CWE 614 & CWE 1004
    //SINK
    com.softwaremill.pekkohttpsession.CookieConfig("session", None, None, false, false, None)
  }

  private def newSessionCookie(): org.apache.pekko.http.scaladsl.model.headers.HttpCookie = {
    val config = insecureSessionCookieConfig()
    //CWE 338
    //SOURCE
    val token  = new scala.util.Random().nextLong().toString
    //CWE 338
    //SINK
    org.apache.pekko.http.scaladsl.model.headers.HttpCookie(config.name, token, secure = config.secure, httpOnly = config.httpOnly)
  }

  private def loadProcessor(className: String): String = scala.util.Try {
    //CWE 470
    //SINK
    val c = Class.forName(className)
    c.getName
  }.getOrElse("unknown")

  private def runProcessor(arg: String): String = scala.util.Try {
    //CWE 88
    //SINK
    val output = Seq("ls", arg).!!
    output
  }.getOrElse("")
}
