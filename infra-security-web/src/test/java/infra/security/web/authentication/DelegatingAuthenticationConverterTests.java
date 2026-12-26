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

package infra.security.web.authentication;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import infra.http.HttpHeaders;
import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.test.web.CodecTestUtils;
import infra.security.web.authentication.www.BasicAuthenticationConverter;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link DelegatingAuthenticationConverter}.
 *
 * @author Max Batischev
 */
@ExtendWith(MockitoExtension.class)
public class DelegatingAuthenticationConverterTests {

  private static final String X_AUTH_TOKEN_HEADER = "X-Auth-Token";

  private static final String TEST_X_AUTH_TOKEN = "test-x-auth-token";

  private static final String TEST_CUSTOM_PRINCIPAL = "test_custom_principal";

  private static final String TEST_CUSTOM_CREDENTIALS = "test_custom_credentials";

  private static final String TEST_BASIC_CREDENTIALS = "username:password";

  private static final String INVALID_BASIC_CREDENTIALS = "invalid_credentials";

  private DelegatingAuthenticationConverter converter;

  @Mock
  private AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource;

  @Test
  public void requestWhenBasicAuthorizationHeaderIsPresentThenAuthenticates() {
    MockRequest request = new MockRequest();
    request.addHeader(HttpHeaders.AUTHORIZATION, "Basic " + CodecTestUtils.encodeBase64(TEST_BASIC_CREDENTIALS));
    this.converter = new DelegatingAuthenticationConverter(
            new BasicAuthenticationConverter(this.authenticationDetailsSource),
            new TestNullableAuthenticationConverter());

    Authentication authentication = this.converter.convert(new MockServerHttpExchange(request));

    assertThat(authentication).isNotNull();
    assertThat(authentication.getName()).isEqualTo("username");
  }

  @Test
  public void requestWhenXAuthHeaderIsPresentThenAuthenticates() {
    MockRequest request = new MockRequest();
    request.addHeader(X_AUTH_TOKEN_HEADER, TEST_X_AUTH_TOKEN);
    this.converter = new DelegatingAuthenticationConverter(new TestAuthenticationConverter(),
            new TestNullableAuthenticationConverter());

    Authentication authentication = this.converter.convert(new MockServerHttpExchange(request));

    assertThat(authentication).isNotNull();
    assertThat(authentication.getName()).isEqualTo(TEST_CUSTOM_PRINCIPAL);
  }

  @Test
  public void requestWhenXAuthHeaderIsPresentThenDoesntAuthenticate() {
    MockRequest request = new MockRequest();
    request.addHeader(X_AUTH_TOKEN_HEADER, TEST_X_AUTH_TOKEN);
    this.converter = new DelegatingAuthenticationConverter(new TestNullableAuthenticationConverter());

    Authentication authentication = this.converter.convert(new MockServerHttpExchange(request));

    assertThat(authentication).isNull();
  }

  @Test
  public void requestWhenInvalidBasicAuthorizationTokenThenError() {
    MockRequest request = new MockRequest();
    request.addHeader(HttpHeaders.AUTHORIZATION, "Basic " + CodecTestUtils.encodeBase64(INVALID_BASIC_CREDENTIALS));
    this.converter = new DelegatingAuthenticationConverter(
            new BasicAuthenticationConverter(this.authenticationDetailsSource),
            new TestNullableAuthenticationConverter());

    assertThatExceptionOfType(BadCredentialsException.class).isThrownBy(() -> this.converter.convert(new MockServerHttpExchange(request)));
  }

  private static class TestAuthenticationConverter implements AuthenticationConverter {

    @Override
    public Authentication convert(ServerHttpExchange request) {
      String header = request.getHeader(X_AUTH_TOKEN_HEADER);
      if (header != null) {
        return new TestingAuthenticationToken(TEST_CUSTOM_PRINCIPAL, TEST_CUSTOM_CREDENTIALS);
      }
      else {
        return null;
      }
    }

  }

  private static class TestNullableAuthenticationConverter implements AuthenticationConverter {

    @Override
    public Authentication convert(ServerHttpExchange request) {
      return null;
    }

  }

}
