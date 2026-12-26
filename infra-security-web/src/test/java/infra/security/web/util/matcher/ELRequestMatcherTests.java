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

package infra.security.web.util.matcher;

import org.junit.jupiter.api.Test;

import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Mike Wiesner
 */
public class ELRequestMatcherTests {

  @Test
  public void testHasIpAddressTrue() {
    ELRequestMatcher requestMatcher = new ELRequestMatcher("hasIpAddress('1.1.1.1')");
    MockRequest request = new MockRequest();
    request.setRemoteAddr("1.1.1.1");
    assertThat(requestMatcher.matches(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  public void testHasIpAddressFalse() {
    ELRequestMatcher requestMatcher = new ELRequestMatcher("hasIpAddress('1.1.1.1')");
    MockRequest request = new MockRequest();
    request.setRemoteAddr("1.1.1.2");
    assertThat(requestMatcher.matches(new MockServerHttpExchange(request))).isFalse();
  }

  @Test
  public void testHasHeaderTrue() {
    ELRequestMatcher requestMatcher = new ELRequestMatcher("hasHeader('User-Agent','MSIE')");
    MockRequest request = new MockRequest();
    request.addHeader("User-Agent", "MSIE");
    assertThat(requestMatcher.matches(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  public void testHasHeaderTwoEntries() {
    ELRequestMatcher requestMatcher = new ELRequestMatcher(
            "hasHeader('User-Agent','MSIE') or hasHeader('User-Agent','Mozilla')");
    MockRequest request = new MockRequest();
    request.addHeader("User-Agent", "MSIE");
    assertThat(requestMatcher.matches(new MockServerHttpExchange(request))).isTrue();
    request = new MockRequest();
    request.addHeader("User-Agent", "Mozilla");
    assertThat(requestMatcher.matches(new MockServerHttpExchange(request))).isTrue();
  }

  @Test
  public void testHasHeaderFalse() {
    ELRequestMatcher requestMatcher = new ELRequestMatcher("hasHeader('User-Agent','MSIE')");
    MockRequest request = new MockRequest();
    request.addHeader("User-Agent", "wrong");
    assertThat(requestMatcher.matches(new MockServerHttpExchange(request))).isFalse();
  }

  @Test
  public void testHasHeaderNull() {
    ELRequestMatcher requestMatcher = new ELRequestMatcher("hasHeader('User-Agent','MSIE')");
    MockRequest request = new MockRequest();
    assertThat(requestMatcher.matches(new MockServerHttpExchange(request))).isFalse();
  }

  @Test
  public void toStringThenFormatted() {
    ELRequestMatcher requestMatcher = new ELRequestMatcher("hasHeader('User-Agent','MSIE')");
    assertThat(requestMatcher.toString()).isEqualTo("EL [el=\"hasHeader('User-Agent','MSIE')\"]");
  }

}
