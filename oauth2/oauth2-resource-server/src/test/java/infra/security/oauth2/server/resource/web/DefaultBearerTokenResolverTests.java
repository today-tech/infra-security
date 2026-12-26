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

package infra.security.oauth2.server.resource.web;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Base64;

import infra.http.HttpStatus;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.server.resource.BearerTokenError;
import infra.security.oauth2.server.resource.BearerTokenErrorCodes;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link DefaultBearerTokenResolver}.
 *
 * @author Vedran Pavic
 */
public class DefaultBearerTokenResolverTests {

  private static final String CUSTOM_HEADER = "custom-header";

  private static final String TEST_TOKEN = "test-token";

  private DefaultBearerTokenResolver resolver;

  @BeforeEach
  public void setUp() {
    this.resolver = new DefaultBearerTokenResolver();
  }

  @Test
  public void resolveWhenValidHeaderIsPresentThenTokenIsResolved() {
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Bearer " + TEST_TOKEN);
    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isEqualTo(TEST_TOKEN);
  }

  // gh-8502
  @Test
  public void resolveWhenHeaderEndsWithPaddingIndicatorThenTokenIsResolved() {
    String token = TEST_TOKEN + "==";
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Bearer " + token);
    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isEqualTo(token);
  }

  @Test
  public void resolveWhenCustomDefinedHeaderIsValidAndPresentThenTokenIsResolved() {
    this.resolver.setBearerTokenHeaderName(CUSTOM_HEADER);
    MockRequest request = new MockRequest();
    request.addHeader(CUSTOM_HEADER, "Bearer " + TEST_TOKEN);
    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isEqualTo(TEST_TOKEN);
  }

  @Test
  public void resolveWhenLowercaseHeaderIsPresentThenTokenIsResolved() {
    MockRequest request = new MockRequest();
    request.addHeader("authorization", "bearer " + TEST_TOKEN);
    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isEqualTo(TEST_TOKEN);
  }

  @Test
  public void resolveWhenNoHeaderIsPresentThenTokenIsNotResolved() {
    MockRequest request = new MockRequest();
    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isNull();
  }

  @Test
  public void resolveWhenHeaderWithWrongSchemeIsPresentThenTokenIsNotResolved() {
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Basic " + Base64.getEncoder().encodeToString("test:test".getBytes()));
    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isNull();
  }

  @Test
  public void resolveWhenHeaderWithMissingTokenIsPresentThenAuthenticationExceptionIsThrown() {
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Bearer ");
    assertThatExceptionOfType(OAuth2AuthenticationException.class).isThrownBy(() -> this.resolver.resolve(new MockServerHttpExchange(request)))
            .withMessageContaining(("Bearer token is malformed"));
  }

  @Test
  public void resolveWhenHeaderWithInvalidCharactersIsPresentThenAuthenticationExceptionIsThrown() {
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Bearer an\"invalid\"token");
    assertThatExceptionOfType(OAuth2AuthenticationException.class).isThrownBy(() -> this.resolver.resolve(new MockServerHttpExchange(request)))
            .withMessageContaining(("Bearer token is malformed"));
  }

  @Test
  public void resolveWhenValidHeaderIsPresentTogetherWithFormParameterThenAuthenticationExceptionIsThrown() {
    this.resolver.setAllowFormEncodedBodyParameter(true);
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Bearer " + TEST_TOKEN);
    request.setMethod("POST");
    request.setContentType("application/x-www-form-urlencoded");
    request.addParameter("access_token", TEST_TOKEN);
    assertThatExceptionOfType(OAuth2AuthenticationException.class).isThrownBy(() -> this.resolver.resolve(new MockServerHttpExchange(request)))
            .withMessageContaining("Found multiple bearer tokens in the request");
  }

  @Test
  public void resolveWhenValidHeaderIsPresentTogetherWithQueryParameterThenAuthenticationExceptionIsThrown() {
    this.resolver.setAllowUriQueryParameter(true);
    MockRequest request = new MockRequest();
    request.addHeader("Authorization", "Bearer " + TEST_TOKEN);
    request.setMethod("GET");
    request.setQueryString("access_token=" + TEST_TOKEN);
    request.addParameter("access_token", TEST_TOKEN);
    assertThatExceptionOfType(OAuth2AuthenticationException.class).isThrownBy(() -> this.resolver.resolve(new MockServerHttpExchange(request)))
            .withMessageContaining("Found multiple bearer tokens in the request");
  }

  // gh-10326
  @Test
  public void resolveWhenRequestContainsTwoAccessTokenQueryParametersThenAuthenticationExceptionIsThrown() {
    this.resolver.setAllowUriQueryParameter(true);
    MockRequest request = new MockRequest();
    request.setMethod("GET");
    request.addParameter("access_token", "token1", "token2");
    assertThatExceptionOfType(OAuth2AuthenticationException.class).isThrownBy(() -> this.resolver.resolve(new MockServerHttpExchange(request)))
            .withMessageContaining("Found multiple bearer tokens in the request");
  }

  // gh-10326
  @Test
  public void resolveWhenRequestContainsTwoAccessTokenFormParametersThenAuthenticationExceptionIsThrown() {
    this.resolver.setAllowFormEncodedBodyParameter(true);
    MockRequest request = new MockRequest();
    request.setMethod("POST");
    request.setContentType("application/x-www-form-urlencoded");
    request.addParameter("access_token", "token1", "token2");
    assertThatExceptionOfType(OAuth2AuthenticationException.class).isThrownBy(() -> this.resolver.resolve(new MockServerHttpExchange(request)))
            .withMessageContaining("Found multiple bearer tokens in the request");
  }

  // gh-10326
  @Test
  public void resolveWhenParameterIsPresentInMultipartRequestAndFormParameterSupportedThenTokenIsNotResolved() {
    this.resolver.setAllowFormEncodedBodyParameter(true);
    MockRequest request = new MockRequest();
    request.setMethod("POST");
    request.setContentType("multipart/form-data");
    request.addParameter("access_token", TEST_TOKEN);
    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isNull();
  }

  @Test
  public void resolveWhenPostAndFormParameterIsPresentAndSupportedThenTokenIsResolved() {
    this.resolver.setAllowFormEncodedBodyParameter(true);
    MockRequest request = new MockRequest();
    request.setMethod("POST");
    request.setContentType("application/x-www-form-urlencoded");
    request.addParameter("access_token", TEST_TOKEN);
    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isEqualTo(TEST_TOKEN);
  }

  @Test
  public void resolveWhenPutAndFormParameterIsPresentAndSupportedThenTokenIsResolved() {
    this.resolver.setAllowFormEncodedBodyParameter(true);

    MockRequest request = new MockRequest();
    request.setMethod("PUT");
    request.setContentType("application/x-www-form-urlencoded");
    request.addParameter("access_token", TEST_TOKEN);

    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isEqualTo(TEST_TOKEN);
  }

  @Test
  public void resolveWhenPatchAndFormParameterIsPresentAndSupportedThenTokenIsResolved() {
    this.resolver.setAllowFormEncodedBodyParameter(true);

    MockRequest request = new MockRequest();
    request.setMethod("PATCH");
    request.setContentType("application/x-www-form-urlencoded");
    request.addParameter("access_token", TEST_TOKEN);

    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isEqualTo(TEST_TOKEN);
  }

  @Test
  public void resolveWhenDeleteAndFormParameterIsPresentAndSupportedThenTokenIsResolved() {
    this.resolver.setAllowFormEncodedBodyParameter(true);

    MockRequest request = new MockRequest();
    request.setMethod("DELETE");
    request.setContentType("application/x-www-form-urlencoded");
    request.addParameter("access_token", TEST_TOKEN);

    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isEqualTo(TEST_TOKEN);
  }

  @Test
  public void resolveWhenGetAndFormParameterIsPresentAndSupportedThenTokenIsNotResolved() {
    this.resolver.setAllowFormEncodedBodyParameter(true);

    MockRequest request = new MockRequest();
    request.setMethod("GET");
    request.setContentType("application/x-www-form-urlencoded");
    request.addParameter("access_token", TEST_TOKEN);

    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isNull();
  }

  @Test
  public void resolveWhenPostAndFormParameterIsSupportedAndQueryParameterIsPresentThenTokenIsNotResolved() {
    this.resolver.setAllowFormEncodedBodyParameter(true);

    MockRequest request = new MockRequest();
    request.setMethod("POST");
    request.setContentType("application/x-www-form-urlencoded");
    request.setQueryString("access_token=" + TEST_TOKEN);
    request.addParameter("access_token", TEST_TOKEN);

    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isNull();
  }

  @Test
  public void resolveWhenPostAndQueryParameterIsSupportedAndFormParameterIsPresentThenTokenIsNotResolved() {
    this.resolver.setAllowUriQueryParameter(true);

    MockRequest request = new MockRequest();
    request.setMethod("POST");
    request.setContentType("application/x-www-form-urlencoded");
    request.setQueryString("access_token=" + TEST_TOKEN);
    request.addParameter("access_token", TEST_TOKEN);

    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isNull();
  }

  @Test
  public void resolveWhenFormParameterIsPresentAndNotSupportedThenTokenIsNotResolved() {
    MockRequest request = new MockRequest();
    request.setMethod("POST");
    request.setContentType("application/x-www-form-urlencoded");
    request.addParameter("access_token", TEST_TOKEN);
    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isNull();
  }

  @Test
  public void resolveWhenQueryParameterIsPresentAndSupportedThenTokenIsResolved() {
    this.resolver.setAllowUriQueryParameter(true);
    MockRequest request = new MockRequest();
    request.setMethod("GET");
    request.setQueryString("access_token=" + TEST_TOKEN);
    request.addParameter("access_token", TEST_TOKEN);
    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isEqualTo(TEST_TOKEN);
  }

  @Test
  public void resolveWhenQueryParameterIsPresentAndNotSupportedThenTokenIsNotResolved() {
    MockRequest request = new MockRequest();
    request.setMethod("GET");
    request.setQueryString("access_token=" + TEST_TOKEN);
    request.addParameter("access_token", TEST_TOKEN);
    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isNull();
  }

  // gh-16038
  @Test
  public void resolveWhenRequestContainsTwoAccessTokenFormParametersAndSupportIsDisabledThenTokenIsNotResolved() {
    MockRequest request = new MockRequest();
    request.setMethod("POST");
    request.setContentType("application/x-www-form-urlencoded");
    request.addParameter("access_token", "token1", "token2");
    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isNull();
  }

  // gh-16038
  @Test
  public void resolveWhenRequestContainsTwoAccessTokenQueryParametersAndSupportIsDisabledThenTokenIsNotResolved() {
    MockRequest request = new MockRequest();
    request.setMethod("GET");
    request.addParameter("access_token", "token1", "token2");
    assertThat(this.resolver.resolve(new MockServerHttpExchange(request))).isNull();
  }

  @Test
  public void resolveWhenQueryParameterIsPresentAndEmptyStringThenTokenIsNotResolved() {
    this.resolver.setAllowUriQueryParameter(true);
    MockRequest request = new MockRequest();
    request.setMethod("GET");
    request.addParameter("access_token", "");
    assertThatExceptionOfType(OAuth2AuthenticationException.class).isThrownBy(() -> this.resolver.resolve(new MockServerHttpExchange(request)))
            .withMessageContaining("The requested token parameter is an empty string")
            .satisfies((e) -> {
              BearerTokenError error = (BearerTokenError) e.getError();
              assertThat(error.getErrorCode()).isEqualTo(BearerTokenErrorCodes.INVALID_REQUEST);
              assertThat(error.getHttpStatus()).isEqualTo(HttpStatus.BAD_REQUEST);
            });
  }

  @Test
  public void resolveWhenFormParameterIsPresentAndEmptyStringThenTokenIsNotResolved() {
    this.resolver.setAllowFormEncodedBodyParameter(true);
    MockRequest request = new MockRequest();
    request.setMethod("POST");
    request.setContentType("application/x-www-form-urlencoded");
    request.addParameter("access_token", "");
    assertThatExceptionOfType(OAuth2AuthenticationException.class).isThrownBy(() -> this.resolver.resolve(new MockServerHttpExchange(request)))
            .withMessageContaining("The requested token parameter is an empty string")
            .satisfies((e) -> {
              BearerTokenError error = (BearerTokenError) e.getError();
              assertThat(error.getErrorCode()).isEqualTo(BearerTokenErrorCodes.INVALID_REQUEST);
              assertThat(error.getHttpStatus()).isEqualTo(HttpStatus.BAD_REQUEST);
            });
  }

}
