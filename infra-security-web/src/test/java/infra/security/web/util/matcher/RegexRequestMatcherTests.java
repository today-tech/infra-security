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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.web.util.matcher;

import org.junit.jupiter.api.Test;

import infra.http.HttpMethod;
import infra.http.server.RequestPath;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;

import static infra.security.web.TestMockHttpRequests.get;
import static infra.security.web.util.matcher.RegexRequestMatcher.regexMatcher;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

/**
 * @author Luke Taylor
 * @author Rob Winch
 */
public class RegexRequestMatcherTests {

  private final ServerHttpExchange request = mock();

  @Test
  public void doesntMatchIfHttpMethodIsDifferent() {
    RegexRequestMatcher matcher = new RegexRequestMatcher(".*", "GET");
    MockRequest request = new MockRequest("POST", "/anything");
    assertThat(matcher.matches(new MockServerHttpExchange(request))).isFalse();
  }

  @Test
  public void matchesIfHttpMethodAndPathMatch() {
    RegexRequestMatcher matcher = new RegexRequestMatcher(".*", "GET");
    MockRequest request = get("/anything").build();
    assertThat(matcher.matches(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  public void queryStringIsMatcherCorrectly() {
    RegexRequestMatcher matcher = new RegexRequestMatcher(".*\\?x=y", "GET");
    MockRequest request = new MockRequest("GET", "/any/path?x=y");
    request.setQueryString("x=y");
    assertThat(matcher.matches(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  public void requestHasNullMethodMatches() {
    RegexRequestMatcher matcher = new RegexRequestMatcher("/something/.*", "GET");
    ServerHttpExchange request = createRequestWithNullMethod("/something/here");
    assertThat(matcher.matches(request)).isTrue();
  }

  @Test
  public void requestHasNullMethodNoMatch() {
    RegexRequestMatcher matcher = new RegexRequestMatcher("/something/.*", "GET");
    ServerHttpExchange request = createRequestWithNullMethod("/nomatch");
    assertThat(matcher.matches(request)).isFalse();
  }

  @Test
  public void requestHasNullMethodAndNullMatcherMatches() {
    RegexRequestMatcher matcher = new RegexRequestMatcher("/something/.*", null);
    ServerHttpExchange request = createRequestWithNullMethod("/something/here");
    assertThat(matcher.matches(request)).isTrue();
  }

  @Test
  public void requestHasNullMethodAndNullMatcherNoMatch() {
    RegexRequestMatcher matcher = new RegexRequestMatcher("/something/.*", null);
    ServerHttpExchange request = createRequestWithNullMethod("/nomatch");
    assertThat(matcher.matches(request)).isFalse();
  }

  @Test
  public void matchesWithCarriageReturn() {
    RegexRequestMatcher matcher = new RegexRequestMatcher(".*", null);
    MockRequest request = new MockRequest("GET", "/blah%0a");
    assertThat(matcher.matches(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  public void matchesWithLineFeed() {
    RegexRequestMatcher matcher = new RegexRequestMatcher(".*", null);
    MockRequest request = new MockRequest("GET", "/blah%0d");
    assertThat(matcher.matches(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  public void toStringThenFormatted() {
    RegexRequestMatcher matcher = new RegexRequestMatcher("/blah", "GET");
    assertThat(matcher.toString()).isEqualTo("Regex [pattern='/blah', GET]");
  }

  @Test
  public void matchesWhenRequestUriMatchesThenMatchesTrue() {
    RegexRequestMatcher matcher = regexMatcher(".*");
    MockRequest request = new MockRequest("GET", "/something/anything");
    assertThat(matcher.matches(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  public void matchesWhenRequestUriDontMatchThenMatchesFalse() {
    RegexRequestMatcher matcher = regexMatcher(".*\\?param=value");
    MockRequest request = new MockRequest("GET", "/something/anything");
    assertThat(matcher.matches(new MockServerHttpExchange(request))).isFalse();
  }

  @Test
  void matchesFullMvcPathAndQueryWhenPrefixIsDeclared() {
    var request = get("/app/items?id=1").buildContext("/app");
    assertThat(regexMatcher("/app/items\\?id=1").matches(request)).isTrue();
    assertThat(regexMatcher("/items\\?id=1").matches(request)).isFalse();
  }

  @Test
  public void matchesWhenRequestMethodMatchesThenMatchesTrue() {
    RegexRequestMatcher matcher = regexMatcher(HttpMethod.GET);
    MockRequest request = new MockRequest("GET", "/something/anything");
    assertThat(matcher.matches(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  public void matchesWhenRequestMethodDontMatchThenMatchesFalse() {
    RegexRequestMatcher matcher = regexMatcher(HttpMethod.POST);
    MockRequest request = new MockRequest("GET", "/something/anything");
    assertThat(matcher.matches(new MockServerHttpExchange(request))).isFalse();
  }

  @Test
  public void staticRegexMatcherWhenNoPatternThenException() {
    assertThatIllegalArgumentException().isThrownBy(() -> regexMatcher((String) null))
            .withMessage("pattern cannot be empty");
  }

  @Test
  public void staticRegexMatcherNoMethodThenException() {
    assertThatIllegalArgumentException().isThrownBy(() -> regexMatcher((HttpMethod) null))
            .withMessage("method is required");
  }

  private ServerHttpExchange createRequestWithNullMethod(String path) {
    given(request.getRequestURI()).willReturn(path);
    given(request.getQueryString()).willReturn("doesntMatter");
    given(request.getRequestPath()).willReturn(RequestPath.parse(path, null));
    return request;
  }

}
