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

package infra.security.web.servlet.util.matcher;

import org.junit.jupiter.api.Test;

import infra.http.HttpMethod;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;

import static infra.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;
import static infra.test.web.mock.request.MockMvcRequestBuilders.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link PathPatternRequestMatcher}
 */
public class PathPatternRequestMatcherTests {

  @Test
  void matcherWhenPatternMatchesRequestThenMatchResult() {
    RequestMatcher matcher = pathPattern("/uri");
    assertThat(matcher.matches(request("/uri"))).isTrue();
  }

  @Test
  void matcherWhenPatternContainsPlaceholdersThenMatchResult() {
    RequestMatcher matcher = pathPattern("/uri/{username}");
    assertThat(matcher.matcher(request("/uri/bob")).getVariables()).containsEntry("username", "bob");
  }

  @Test
  void matcherWhenOnlyPathInfoMatchesThenNoMatch() {
    RequestMatcher matcher = pathPattern("/uri");
    assertThat(matcher.matches(request("GET", "/mvc/uri"))).isFalse();
  }

  @Test
  void matcherWhenUriContainsServletPathThenMatch() {
    RequestMatcher matcher = pathPattern("/mvc/uri");
    assertThat(matcher.matches(request("GET", "/mvc/uri"))).isTrue();
  }

  @Test
  void matcherWhenSameMethodThenMatchResult() {
    RequestMatcher matcher = pathPattern(HttpMethod.GET, "/uri");
    assertThat(matcher.matches(request("/uri"))).isTrue();
  }

  @Test
  void matcherWhenDifferentPathThenNoMatch() {
    RequestMatcher matcher = pathPattern(HttpMethod.GET, "/uri");
    assertThat(matcher.matches(request("GET", "/urj"))).isFalse();
  }

  @Test
  void matcherWhenDifferentMethodThenNoMatch() {
    RequestMatcher matcher = pathPattern(HttpMethod.GET, "/uri");
    assertThat(matcher.matches(request("POST", "/mvc/uri"))).isFalse();
  }

  @Test
  void matcherWhenNoMethodThenMatches() {
    RequestMatcher matcher = pathPattern("/uri");
    assertThat(matcher.matches(request("POST", "/uri"))).isTrue();
    assertThat(matcher.matches(request("GET", "/uri"))).isTrue();
  }

  @Test
  void matcherWhenMultiServletPathThenMatches() {
    PathPatternRequestMatcher.Builder servlet = PathPatternRequestMatcher.withDefaults().basePath("/servlet/path");
    RequestMatcher matcher = servlet.matcher(HttpMethod.GET, "/endpoint");
    MockRequest mock = get("/servlet/path/endpoint").buildRequest(null);
    assertThat(matcher.matches(new MockServerHttpExchange(mock))).isTrue();
  }

  @Test
  void servletPathWhenEndsWithSlashOrStarThenIllegalArgument() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> PathPatternRequestMatcher.withDefaults().basePath("/path/**"));
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> PathPatternRequestMatcher.withDefaults().basePath("/path/*"));
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> PathPatternRequestMatcher.withDefaults().basePath("/path/"));
  }

  @Test
  void testEqualsWithSameAndDifferentHttpMethod() {
    PathPatternRequestMatcher.Builder builder = PathPatternRequestMatcher.withDefaults();
    PathPatternRequestMatcher matcher1 = builder.matcher(HttpMethod.GET, "/foo");
    PathPatternRequestMatcher matcher2 = builder.matcher(HttpMethod.GET, "/foo");
    PathPatternRequestMatcher matcher3 = builder.matcher(HttpMethod.POST, "/foo");
    assertThat(matcher1).isEqualTo(matcher2);
    assertThat(matcher1).isNotEqualTo(matcher3);
  }

  MockServerHttpExchange request(String uri) {
    return new MockServerHttpExchange(new MockRequest("GET", uri));
  }

  MockServerHttpExchange request(String method, String uri) {
    MockRequest request = new MockRequest(method, uri);
    return new MockServerHttpExchange(request);
  }

}
