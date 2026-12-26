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

package infra.security.oauth2.server.authorization.web.authentication;

import org.junit.jupiter.api.Test;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

import infra.http.HttpHeaders;
import infra.security.core.Authentication;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.ClientAuthenticationMethod;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.core.endpoint.PkceParameterNames;
import infra.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.entry;

/**
 * Tests for {@link ClientSecretBasicAuthenticationConverter}.
 *
 * @author Patryk Kostrzewa
 * @author Joe Grandja
 */
public class ClientSecretBasicAuthenticationConverterTests {

  private ClientSecretBasicAuthenticationConverter converter = new ClientSecretBasicAuthenticationConverter();

  @Test
  public void convertWhenAuthorizationHeaderEmptyThenReturnNull() {
    MockRequest request = new MockRequest();
    Authentication authentication = this.converter.convert(new MockServerHttpExchange(request));
    assertThat(authentication).isNull();
  }

  @Test
  public void convertWhenAuthorizationHeaderNotBasicThenReturnNull() {
    MockRequest request = new MockRequest();
    request.addHeader(HttpHeaders.AUTHORIZATION, "Bearer token");
    Authentication authentication = this.converter.convert(new MockServerHttpExchange(request));
    assertThat(authentication).isNull();
  }

  @Test
  public void convertWhenAuthorizationHeaderBasicWithMissingCredentialsThenThrowOAuth2AuthenticationException() {
    MockRequest request = new MockRequest();
    request.addHeader(HttpHeaders.AUTHORIZATION, "Basic ");
    assertThatExceptionOfType(OAuth2AuthenticationException.class).isThrownBy(() -> this.converter.convert(new MockServerHttpExchange(request)))
            .extracting(OAuth2AuthenticationException::getError)
            .extracting("errorCode")
            .isEqualTo(OAuth2ErrorCodes.INVALID_REQUEST);
  }

  @Test
  public void convertWhenAuthorizationHeaderBasicWithInvalidBase64ThenThrowOAuth2AuthenticationException() {
    MockRequest request = new MockRequest();
    request.addHeader(HttpHeaders.AUTHORIZATION, "Basic clientId:secret");
    assertThatExceptionOfType(OAuth2AuthenticationException.class).isThrownBy(() -> this.converter.convert(new MockServerHttpExchange(request)))
            .extracting(OAuth2AuthenticationException::getError)
            .extracting("errorCode")
            .isEqualTo(OAuth2ErrorCodes.INVALID_REQUEST);
  }

  @Test
  public void convertWhenAuthorizationHeaderBasicWithMissingSecretThenThrowOAuth2AuthenticationException()
          throws Exception {
    MockRequest request = new MockRequest();
    request.addHeader(HttpHeaders.AUTHORIZATION, "Basic " + encodeBasicAuth("clientId", ""));
    assertThatExceptionOfType(OAuth2AuthenticationException.class).isThrownBy(() -> this.converter.convert(new MockServerHttpExchange(request)))
            .extracting(OAuth2AuthenticationException::getError)
            .extracting("errorCode")
            .isEqualTo(OAuth2ErrorCodes.INVALID_REQUEST);
  }

  @Test
  public void convertWhenAuthorizationHeaderBasicWithValidCredentialsThenReturnClientAuthenticationToken()
          throws Exception {
    MockRequest request = new MockRequest();
    request.addHeader(HttpHeaders.AUTHORIZATION, "Basic " + encodeBasicAuth("clientId", "secret"));
    OAuth2ClientAuthenticationToken authentication = (OAuth2ClientAuthenticationToken) this.converter
            .convert(new MockServerHttpExchange(request));
    assertThat(authentication.getPrincipal()).isEqualTo("clientId");
    assertThat(authentication.getCredentials()).isEqualTo("secret");
    assertThat(authentication.getClientAuthenticationMethod())
            .isEqualTo(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
  }

  @Test
  public void convertWhenConfidentialClientWithPkceParametersThenAdditionalParametersIncluded() throws Exception {
    MockRequest request = createPkceTokenRequest();
    request.addParameter("custom-param", "custom-value-1", "custom-value-2");
    request.addHeader(HttpHeaders.AUTHORIZATION, "Basic " + encodeBasicAuth("clientId", "secret"));
    OAuth2ClientAuthenticationToken authentication = (OAuth2ClientAuthenticationToken) this.converter
            .convert(new MockServerHttpExchange(request));
    assertThat(authentication.getPrincipal()).isEqualTo("clientId");
    assertThat(authentication.getCredentials()).isEqualTo("secret");
    assertThat(authentication.getClientAuthenticationMethod())
            .isEqualTo(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
    assertThat(authentication.getAdditionalParameters()).containsOnly(
            entry(OAuth2ParameterNames.GRANT_TYPE, AuthorizationGrantType.AUTHORIZATION_CODE.getValue()),
            entry(OAuth2ParameterNames.CODE, "code"), entry(PkceParameterNames.CODE_VERIFIER, "code-verifier-1"),
            entry("custom-param", new String[] { "custom-value-1", "custom-value-2" }));
  }

  private static String encodeBasicAuth(String clientId, String secret) throws Exception {
    clientId = URLEncoder.encode(clientId, StandardCharsets.UTF_8.name());
    secret = URLEncoder.encode(secret, StandardCharsets.UTF_8.name());
    String credentialsString = clientId + ":" + secret;
    byte[] encodedBytes = Base64.getEncoder().encode(credentialsString.getBytes(StandardCharsets.UTF_8));
    return new String(encodedBytes, StandardCharsets.UTF_8);
  }

  private static MockRequest createPkceTokenRequest() {
    MockRequest request = new MockRequest();
    request.addParameter(OAuth2ParameterNames.GRANT_TYPE, AuthorizationGrantType.AUTHORIZATION_CODE.getValue());
    request.addParameter(OAuth2ParameterNames.CODE, "code");
    request.addParameter(PkceParameterNames.CODE_VERIFIER, "code-verifier-1");
    return request;
  }

}
