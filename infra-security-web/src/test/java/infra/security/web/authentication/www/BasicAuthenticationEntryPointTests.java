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

package infra.security.web.authentication.www;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.List;

import infra.http.HttpHeaders;
import infra.http.HttpStatus;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.DisabledException;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests {@link BasicAuthenticationEntryPoint}.
 *
 * @author Ben Alex
 * @author Andrey Litvitski
 */
public class BasicAuthenticationEntryPointTests {

  @Test
  public void testDetectsMissingRealmName() {
    BasicAuthenticationEntryPoint ep = new BasicAuthenticationEntryPoint();
    assertThatIllegalArgumentException().isThrownBy(ep::afterPropertiesSet)
            .withMessage("realmName must be specified");
  }

  @Test
  public void testGettersSetters() {
    BasicAuthenticationEntryPoint ep = new BasicAuthenticationEntryPoint();
    ep.setRealmName("realm");
    assertThat(ep.getRealmName()).isEqualTo("realm");
  }

  @Test
  public void testNormalOperation() throws Exception {
    BasicAuthenticationEntryPoint ep = new BasicAuthenticationEntryPoint();
    ep.setRealmName("hello");
    MockRequest request = new MockRequest();
    request.setRequestURI("/some_path");
    MockResponse response = new MockResponse();
    // ep.afterPropertiesSet();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    ep.commence(context, new DisabledException("These are the jokes kid"));
    context.flush();
    assertThat(response.getStatus()).isEqualTo(HttpStatus.UNAUTHORIZED.value());
    assertThat(response.getErrorMessage()).isNull();
    assertThat(response.getHeader("WWW-Authenticate")).isEqualTo("Basic realm=\"hello\", charset=\"UTF-8\"");
  }

  @Test
  void commenceWhenResponseHasHeaderThenOverride() throws IOException {
    BasicAuthenticationEntryPoint ep = new BasicAuthenticationEntryPoint();
    ep.setRealmName("hello");
    MockRequest request = new MockRequest();
    request.setRequestURI("/some_path");
    MockResponse response = new MockResponse();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    context.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"test\"");

    ep.commence(context, new DisabledException("Disabled"));
    context.flush();
    List<String> headers = response.getHeaders("WWW-Authenticate");
    assertThat(headers).hasSize(1);
    assertThat(headers.get(0)).isEqualTo("Basic realm=\"hello\", charset=\"UTF-8\"");
  }

  @Test
  void commenceWhenDefaultThenIncludesUtf8Charset() throws Exception {
    BasicAuthenticationEntryPoint entryPoint = new BasicAuthenticationEntryPoint();
    entryPoint.setRealmName("TestRealm");
    entryPoint.afterPropertiesSet();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    entryPoint.commence(context, new BadCredentialsException("test"));
    context.flush();
    assertThat(response.getHeader("WWW-Authenticate")).isEqualTo("Basic realm=\"TestRealm\", charset=\"UTF-8\"");
  }

  @Test
  void commenceWhenCharsetIsNullThenOmitsCharset() throws Exception {
    BasicAuthenticationEntryPoint entryPoint = new BasicAuthenticationEntryPoint();
    entryPoint.setRealmName("TestRealm");
    entryPoint.setCharset(null);
    entryPoint.afterPropertiesSet();
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    entryPoint.commence(context, new BadCredentialsException("test"));
    context.flush();
    assertThat(response.getHeader("WWW-Authenticate")).isEqualTo("Basic realm=\"TestRealm\"");
  }

}
