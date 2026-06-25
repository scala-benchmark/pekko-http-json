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

object Validators {

  def validateUrlFormat(url: String): String = {
    if (!url.startsWith("http://") && !url.startsWith("https://")) {
      println(s"Warning: URL '$url' does not start with http:// or https://")
    }
    url
  }

  def validateUrlLength(url: String): String = {
    if (url.length > 2048) {
      println(s"Warning: URL length ${url.length} exceeds recommended maximum of 2048 characters")
    }
    url
  }

  def validateXPathExpression(xpath: String): String = {
    if (xpath.isEmpty) {
      println("Warning: XPath expression is empty")
    }
    xpath
  }

  def validateXPathSyntax(xpath: String): String = {
    if (!xpath.contains("/")) {
      println(s"Warning: XPath '$xpath' may not be a valid path expression")
    }
    xpath
  }

  def validateXmlContent(xml: String): String = {
    if (!xml.trim.startsWith("<")) {
      println(s"Warning: Content does not appear to be valid XML")
    }
    xml
  }

  def validateXmlLength(xml: String): String = {
    if (xml.length > 1048576) {
      println(s"Warning: XML content length ${xml.length} exceeds 1MB")
    }
    xml
  }

  def validateRegexPattern(pattern: String): String = {
    if (pattern.isEmpty) {
      println("Warning: Regex pattern is empty")
    }
    pattern
  }

  def validateRegexComplexity(pattern: String): String = {
    val nestedQuantifiers = pattern.count(_ == '*') + pattern.count(_ == '+')
    if (nestedQuantifiers > 5) {
      println(s"Warning: Regex pattern has $nestedQuantifiers quantifiers, may be complex")
    }
    pattern
  }

  def validateInputData(data: String): String = {
    if (data.isEmpty) {
      println("Warning: Input data is empty")
    }
    data
  }

  def validateInputLength(data: String): String = {
    if (data.length > 10000) {
      println(s"Warning: Input data length ${data.length} is very long")
    }
    data
  }

  def validatePasswordFormat(password: String): String = {
    if (password.length < 6) {
      println("Warning: Password is shorter than 6 characters")
    }
    password
  }

  def validatePasswordChars(password: String): String = {
    if (!password.exists(_.isDigit)) {
      println("Warning: Password does not contain digits")
    }
    password
  }

  def validateRedirectUrl(url: String): String = {
    if (url.contains("javascript:")) {
      println("Warning: URL contains javascript: protocol")
    }
    url
  }

  def validateRedirectDomain(url: String): String = {
    if (url.contains("..")) {
      println("Warning: URL contains path traversal characters")
    }
    url
  }

  def validateDbHost(host: String): String = {
    if (host.contains("/")) {
      println(s"Warning: DB host '$host' contains path separators")
    }
    host
  }
}
