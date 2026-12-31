/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.web.firewall;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import infra.http.HttpMethod;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;

import static infra.security.web.TestMockHttpRequests.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * @author Rob Winch
 * @author Eddú Meléndez
 * @author Jinwoo Bae
 */
class StrictHttpFirewallTests {

  public String[] unnormalizedPaths = { "/..", "/./path/", "/path/path/.", "/path/path//.", "./path/../path//.",
          "./path", ".//path", ".", "//path", "//path/path", "//path//path", "/path//path" };

  private StrictHttpFirewall firewall = new StrictHttpFirewall();

  private MockRequest request = new MockRequest("GET", "");

  // blocks XST attacks
  @Test
  public void getFirewalledRequestWhenTraceMethodThenThrowsRequestRejectedException() {
    this.request.setMethod(HttpMethod.TRACE.name());
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenAllowedThenNoException() {
    List<String> allowedMethods = Arrays.asList("DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT");
    for (String allowedMethod : allowedMethods) {
      this.request = new MockRequest(allowedMethod, "");
      this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
    }
  }

  @Test
  public void getFirewalledRequestWhenInvalidMethodAndAnyMethodThenNoException() {
    this.firewall.setUnsafeAllowAnyHttpMethod(true);
    this.request.setMethod("INVALID");
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenRequestURINotNormalizedThenThrowsRequestRejectedException() {
    for (String path : this.unnormalizedPaths) {
      this.request = new MockRequest("GET", "");
      this.request.setRequestURI(path);
      assertThatExceptionOfType(RequestRejectedException.class)
              .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
    }
  }

  @Test
  public void getFirewalledRequestWhenContextPathNotNormalizedThenThrowsRequestRejectedException() {
    for (String path : this.unnormalizedPaths) {
      this.request = new MockRequest("GET", path);
      assertThatExceptionOfType(RequestRejectedException.class)
              .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
    }
  }

  @Test
  public void getFirewalledRequestWhenBuilderProvidesUnnormalizedPathThenThrowsRequestRejectedException() {
    for (String path : this.unnormalizedPaths) {
      this.request = get().requestUri(path).build();
      assertThatExceptionOfType(RequestRejectedException.class)
              .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
    }
  }

  @Test
  public void getFirewalledRequestWhenPathInfoNotNormalizedThenThrowsRequestRejectedException() {
    for (String path : this.unnormalizedPaths) {
      this.request = new MockRequest("GET", path);
      assertThatExceptionOfType(RequestRejectedException.class)
              .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
    }
  }

  @Test
  public void getFirewalledRequestWhenSemicolonInContextPathThenThrowsRequestRejectedException() {
    this.request.setRequestURI(";/context");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenSemicolonInBasePathThenThrowsRequestRejectedException() {
    this.request.setRequestURI("/spring;/");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenSemicolonInRequestUriThenThrowsRequestRejectedException() {
    this.request.setRequestURI("/path;/");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenEncodedSemicolonInRequestUriThenThrowsRequestRejectedException() {
    this.request.setRequestURI("/path%3B/");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenLowercaseEncodedSemicolonInContextPathThenThrowsRequestRejectedException() {
    request.setRequestURI("%3b/context");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenLowercaseEncodedSemicolonInBasePathThenThrowsRequestRejectedException() {
    this.request.setRequestURI("/infra%3b/");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenLowercaseEncodedSemicolonInRequestUriThenThrowsRequestRejectedException() {
    this.request.setRequestURI("/path%3b/");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenSemicolonInContextPathAndAllowSemicolonThenNoException() {
    this.firewall.setAllowSemicolon(true);
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenSemicolonInBasePathAndAllowSemicolonThenNoException() {
    this.request.setRequestURI("/api;/resource");
    this.firewall.setAllowSemicolon(true);
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenSemicolonInPathInfoAndAllowSemicolonThenNoException() {
    this.firewall.setAllowSemicolon(true);
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenSemicolonInRequestUriAndAllowSemicolonThenNoException() {
    this.firewall.setAllowSemicolon(true);
    this.request.setRequestURI("/path;/");
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenEncodedSemicolonInContextPathAndAllowSemicolonThenNoException() {
    this.firewall.setAllowUrlEncodedPercent(true);
    this.firewall.setAllowSemicolon(true);
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenEncodedSemicolonInBasePathAndAllowSemicolonThenNoException() {
    this.request.setRequestURI("/api%3B/resource");
    this.firewall.setAllowUrlEncodedPercent(true);
    this.firewall.setAllowSemicolon(true);
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenEncodedSemicolonInPathInfoAndAllowSemicolonThenNoException() {
    this.firewall.setAllowUrlEncodedPercent(true);
    this.firewall.setAllowSemicolon(true);
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenLowercaseEncodedSemicolonInContextPathAndAllowSemicolonThenNoException() {
    this.firewall.setAllowUrlEncodedPercent(true);
    this.firewall.setAllowSemicolon(true);
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenLowercaseEncodedSemicolonInBasePathAndAllowSemicolonThenNoException() {
    this.request.setRequestURI("/api%3b/resource");
    this.firewall.setAllowUrlEncodedPercent(true);
    this.firewall.setAllowSemicolon(true);
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenLowercaseEncodedSemicolonInPathInfoAndAllowSemicolonThenNoException() {
    this.firewall.setAllowUrlEncodedPercent(true);
    this.firewall.setAllowSemicolon(true);
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenEncodedPeriodInThenThrowsRequestRejectedException() {
    this.request.setRequestURI("/%2E/");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenLowercaseEncodedPeriodInThenThrowsRequestRejectedException() {
    this.request.setRequestURI("/%2e/");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenExceedsLowerboundAsciiThenException() {
    this.request.setRequestURI("/\u0019");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenContainsLowerboundAsciiThenNoException() {
    this.request.setRequestURI("/ ");
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenContainsUpperboundAsciiThenNoException() {
    this.request.setRequestURI("/~");
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenJapaneseCharacterThenNoException() {
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenExceedsUpperboundAsciiThenException() {
    this.request.setRequestURI("/\u007f");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenContainsNullThenException() {
    this.request.setRequestURI("/\0");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenContainsEncodedNullThenException() {
    this.request.setRequestURI("/something%00/");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenContainsLowercaseEncodedLineFeedThenException() {
    this.request.setRequestURI("/something%0a/");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenContainsUppercaseEncodedLineFeedThenException() {
    this.request.setRequestURI("/something%0A/");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenContainsLineFeedThenException() {
    this.request.setRequestURI("/something\n/");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenContainsLowercaseEncodedCarriageReturnThenException() {
    this.request.setRequestURI("/something%0d/");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenContainsUppercaseEncodedCarriageReturnThenException() {
    this.request.setRequestURI("/something%0D/");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenContainsCarriageReturnThenException() {
    this.request.setRequestURI("/something\r/");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenContainsLineFeedAndAllowedThenException() {
    this.firewall.setAllowUrlEncodedLineFeed(true);
    this.request.setRequestURI("/something\n/");
    // Expected an error because the line feed is decoded in an encoded part of the
    // URL
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenPathContainsEncodedLineFeedAndAllowedThenNoException() {
    this.request.setRequestURI("/api%0A/resource");
    this.firewall.setAllowUrlEncodedPercent(true);
    this.firewall.setAllowUrlEncodedLineFeed(true);
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenContainsCarriageReturnAndAllowedThenNoException() {
    this.firewall.setAllowUrlEncodedCarriageReturn(true);
    this.request.setRequestURI("/something\r/");
    // Expected an error because the carriage return is decoded in an encoded part of
    // the URL
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenPathContainsEncodedCarriageReturnAndAllowedThenNoException() {
    this.request.setRequestURI("/api%0D/resource");
    this.firewall.setAllowUrlEncodedPercent(true);
    this.firewall.setAllowUrlEncodedCarriageReturn(true);
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenPathContainsEncodedLineSeparatorAndAllowedThenNoException() {
    this.request.setRequestURI("/api%E2%80%A8/resource");
    this.firewall.setAllowUrlEncodedPercent(true);
    this.firewall.setAllowUrlEncodedLineSeparator(true);
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenPathContainsEncodedParagraphSeparatorAndAllowedThenNoException() {
    this.request.setRequestURI("/api%E2%80%A9/resource");
    this.firewall.setAllowUrlEncodedPercent(true);
    this.firewall.setAllowUrlEncodedParagraphSeparator(true);
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  /**
   * On WebSphere 8.5 a URL like /context-root/a/b;%2f1/c can bypass a rule on /a/b/c
   * because the pathInfo is /a/b;/1/c which ends up being /a/b/1/c while Web MVC
   * will strip the ; content from requestURI before the path is URL decoded.
   */
  @Test
  public void getFirewalledRequestWhenLowercaseEncodedPathThenException() {
    this.request.setRequestURI("/context-root/a/b;%2f1/c");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenUppercaseEncodedPathThenException() {
    this.request.setRequestURI("/context-root/a/b;%2F1/c");
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestWhenRemoveFromDecodedUrlBlacklistThenNoException() {
    MockRequest request = new MockRequest("GET", "");
    this.firewall.getDecodedUrlBlocklist().removeAll(Arrays.asList("//"));
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenRemoveFromDecodedUrlBlocklistThenNoException() {
    MockRequest request = new MockRequest("GET", "");
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenTrustedDomainThenNoException() {
    this.request.addHeader("Host", "example.org");
    this.firewall.setAllowedHostnames((hostname) -> hostname.equals("example.org"));
    this.firewall.getFirewalledContext(new MockServerHttpExchange(request));
  }

  @Test
  public void getFirewalledRequestWhenUntrustedDomainThenException() {
    this.request.addHeader("Host", "example.org");
    this.firewall.setAllowedHostnames((hostname) -> hostname.equals("myexample.org"));
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> this.firewall.getFirewalledContext(new MockServerHttpExchange(request)));
  }

  @Test
  public void getFirewalledRequestGetHeaderWhenNotAllowedHeaderNameThenException() {
    this.firewall.setAllowedHeaderNames((name) -> !name.equals("bad name"));
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class).isThrownBy(() -> request.getHeader("bad name"));
  }

  @Test
  public void getFirewalledRequestWhenHeaderNameNotAllowedWithAugmentedHeaderNamesThenException() {
    this.firewall
            .setAllowedHeaderNames(StrictHttpFirewall.ALLOWED_HEADER_NAMES.and((name) -> !name.equals("bad name")));
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class).isThrownBy(() -> request.getHeader("bad name"));
  }

  @Test
  public void getFirewalledRequestGetHeaderWhenNotAllowedHeaderValueThenException() {
    this.request.addHeader("good name", "bad value");
    this.firewall.setAllowedHeaderValues((value) -> !value.equals("bad value"));
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class).isThrownBy(() -> request.getHeader("good name"));
  }

  @Test
  public void getFirewalledRequestWhenHeaderValueNotAllowedWithAugmentedHeaderValuesThenException() {
    this.request.addHeader("good name", "bad value");
    this.firewall.setAllowedHeaderValues(
            StrictHttpFirewall.ALLOWED_HEADER_VALUES.and((value) -> !value.equals("bad value")));
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class).isThrownBy(() -> request.getHeader("good name"));
  }

  @Test
  public void getFirewalledRequestGetIntHeaderWhenControlCharacterInHeaderNameThenException() {
    this.request.addHeader("Bad\0Name", "some value");
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class).isThrownBy(() -> request.getHeader("Bad\0Name"));
  }

  @Test
  public void getFirewalledRequestGetHeaderWhenControlCharacterInHeaderNameThenException() {
    this.request.addHeader("Bad\0Name", "some value");
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class).isThrownBy(() -> request.getHeader("Bad\0Name"));
  }

  @Test
  public void getFirewalledRequestGetHeaderWhenUndefinedCharacterInHeaderNameThenException() {
    this.request.addHeader("Bad\uFFFEName", "some value");
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class).isThrownBy(() -> request.getHeader("Bad\uFFFEName"));
  }

  @Test
  public void getFirewalledRequestGetHeadersWhenControlCharacterInHeaderNameThenException() {
    this.request.addHeader("Bad\0Name", "some value");
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class).isThrownBy(() -> request.getHeaders("Bad\0Name"));
  }

  @Test
  public void getFirewalledRequestGetHeaderNamesWhenControlCharacterInHeaderNameThenException() {
    this.request.addHeader("Bad\0Name", "some value");
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> request.getHeaderNames().iterator().next());
  }

  @Test
  public void getFirewalledRequestGetHeaderWhenControlCharacterInHeaderValueThenException() {
    this.request.addHeader("Something", "bad\0value");
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class).isThrownBy(() -> request.getHeader("Something"));
  }

  @Test
  public void getFirewalledRequestGetHeaderWhenHorizontalTabInHeaderValueThenNoException() {
    this.request.addHeader("Something", "tab\tvalue");
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThat(request.getHeader("Something")).isEqualTo("tab\tvalue");
  }

  @Test
  public void getFirewalledRequestGetHeaderWhenUndefinedCharacterInHeaderValueThenException() {
    this.request.addHeader("Something", "bad\uFFFEvalue");
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class).isThrownBy(() -> request.getHeader("Something"));
  }

  @Test
  public void getFirewalledRequestGetHeadersWhenControlCharacterInHeaderValueThenException() {
    this.request.addHeader("Something", "bad\0value");
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> request.getHeaders("Something").iterator().next());
  }

  @Test
  public void getFirewalledRequestGetParameterWhenControlCharacterInParameterNameThenException() {
    this.request.addParameter("Bad\0Name", "some value");
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class).isThrownBy(() -> request.getParameter("Bad\0Name"));
  }

  @Test
  public void getFirewalledRequestGetParameterMapWhenControlCharacterInParameterNameThenException() {
    this.request.addParameter("Bad\0Name", "some value");
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class).isThrownBy(request::getParameters);
  }

  @Test
  public void getFirewalledRequestGetParameterValuesWhenNotAllowedInParameterValueThenException() {
    this.firewall.setAllowedParameterValues((value) -> !value.equals("bad value"));
    this.request.addParameter("Something", "bad value");
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> request.getParameterValues("Something"));
  }

  @Test
  public void getFirewalledRequestWhenParameterValueNotAllowedWithAugmentedParameterValuesThenException() {
    this.request.addParameter("Something", "bad value");
    this.firewall.setAllowedParameterValues(
            StrictHttpFirewall.ALLOWED_PARAMETER_VALUES.and((value) -> !value.equals("bad value")));
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> request.getParameterValues("Something"));
  }

  @Test
  public void getFirewalledRequestGetParameterValuesWhenNotAllowedInParameterNameThenException() {
    this.firewall.setAllowedParameterNames((value) -> !value.equals("bad name"));
    this.request.addParameter("bad name", "good value");
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> request.getParameterValues("bad name"));
  }

  @Test
  public void getFirewalledRequestWhenParameterNameNotAllowedWithAugmentedParameterNamesThenException() {
    this.request.addParameter("bad name", "good value");
    this.firewall.setAllowedParameterNames(
            StrictHttpFirewall.ALLOWED_PARAMETER_NAMES.and((value) -> !value.equals("bad name")));
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThatExceptionOfType(RequestRejectedException.class)
            .isThrownBy(() -> request.getParameterValues("bad name"));
  }

  @Test
  public void getFirewalledRequestGetHeaderWhenNameIsNullThenNull() {
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThat(request.getHeader(null)).isNull();
  }

  @Test
  public void getFirewalledRequestGetHeadersWhenNameIsNullThenEmptyEnumeration() {
    ServerHttpExchange request = this.firewall.getFirewalledContext(new MockServerHttpExchange(this.request));
    assertThat(request.getHeaders(null).iterator().hasNext()).isFalse();
  }

}
