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

package infra.security.web.authentication.www;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import infra.web.mock.MockRequest;

import infra.security.authentication.AuthenticationDetailsSource;
import infra.security.authentication.BadCredentialsException;
import infra.security.authentication.UsernamePasswordAuthenticationToken;
import infra.security.test.web.CodecTestUtils;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * @author Sergey Bespalov
 */
@ExtendWith(MockitoExtension.class)
public class BasicAuthenticationConverterTests {

  @Mock
  private AuthenticationDetailsSource<ServerHttpExchange, ?> authenticationDetailsSource;

  private BasicAuthenticationConverter converter;

  @BeforeEach
  public void setup() {
    this.converter = new BasicAuthenticationConverter(this.authenticationDetailsSource);
  }

  @Test
  public void testNormalOperation() {
    String token = "rod:koala";
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Basic " + CodecTestUtils.encodeBase64(token));
    UsernamePasswordAuthenticationToken authentication = this.converter.convert(new MockServerHttpExchange(request));
    verify(this.authenticationDetailsSource).buildDetails(any());
    assertThat(authentication).isNotNull();
    assertThat(authentication.getName()).isEqualTo("rod");
  }

  @Test
  public void requestWhenAuthorizationSchemeInMixedCaseThenAuthenticates() {
    String token = "rod:koala";
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "BaSiC " + CodecTestUtils.encodeBase64(token));
    UsernamePasswordAuthenticationToken authentication = this.converter.convert(new MockServerHttpExchange(request));
    verify(this.authenticationDetailsSource).buildDetails(any());
    assertThat(authentication).isNotNull();
    assertThat(authentication.getName()).isEqualTo("rod");
  }

  @Test
  public void testWhenUnsupportedAuthorizationHeaderThenIgnored() {
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Bearer someOtherToken");
    UsernamePasswordAuthenticationToken authentication = this.converter.convert(new MockServerHttpExchange(request));
    verifyNoMoreInteractions(this.authenticationDetailsSource);
    assertThat(authentication).isNull();
  }

  @Test
  public void testWhenInvalidBasicAuthorizationTokenThenError() {
    String token = "NOT_A_VALID_TOKEN_AS_MISSING_COLON";
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Basic " + CodecTestUtils.encodeBase64(token));
    assertThatExceptionOfType(BadCredentialsException.class).isThrownBy(() -> this.converter.convert(new MockServerHttpExchange(request)));
  }

  @Test
  public void testWhenInvalidBase64ThenError() {
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Basic NOT_VALID_BASE64");
    assertThatExceptionOfType(BadCredentialsException.class).isThrownBy(() -> this.converter.convert(new MockServerHttpExchange(request)));
  }

  @Test
  public void convertWhenEmptyPassword() {
    String token = "rod:";
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Basic " + CodecTestUtils.encodeBase64(token));
    UsernamePasswordAuthenticationToken authentication = this.converter.convert(new MockServerHttpExchange(request));
    verify(this.authenticationDetailsSource).buildDetails(any());
    assertThat(authentication).isNotNull();
    assertThat(authentication.getName()).isEqualTo("rod");
    assertThat(authentication.getCredentials()).isEqualTo("");
  }

  @Test
  public void requestWhenEmptyBasicAuthorizationHeaderTokenThenError() {
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Basic ");
    assertThatExceptionOfType(BadCredentialsException.class).isThrownBy(() -> this.converter.convert(new MockServerHttpExchange(request)));
  }

}
