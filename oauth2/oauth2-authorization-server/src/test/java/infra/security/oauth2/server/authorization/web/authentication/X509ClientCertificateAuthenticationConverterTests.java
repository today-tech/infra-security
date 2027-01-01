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

package infra.security.oauth2.server.authorization.web.authentication;

import org.junit.jupiter.api.Test;

import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;

import java.security.cert.X509Certificate;

import infra.security.core.Authentication;
import infra.security.oauth2.core.AuthorizationGrantType;
import infra.security.oauth2.core.ClientAuthenticationMethod;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import infra.security.oauth2.server.authorization.util.TestX509Certificates;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.entry;

/**
 * Tests for {@link X509ClientCertificateAuthenticationConverter}.
 *
 * @author Joe Grandja
 */
public class X509ClientCertificateAuthenticationConverterTests {

  private final X509ClientCertificateAuthenticationConverter converter = new X509ClientCertificateAuthenticationConverter();

  @Test
  public void convertWhenMissingX509CertificateThenReturnNull() {
    MockRequest request = new MockRequest();
    Authentication authentication = this.converter.convert(new MockServerHttpExchange(request));
    assertThat(authentication).isNull();
  }

  @Test
  void malformedCertificateChainDoesNotProduceClientAuthentication() {
    MockServerHttpExchange exchange = new MockServerHttpExchange();
    exchange.addParameter(OAuth2ParameterNames.CLIENT_ID, "client-1");
    exchange.setAttribute("web.request.X509Certificate", "CN=client-1");
    assertThat(this.converter.convert(exchange)).isNull();
    exchange.setAttribute("web.request.X509Certificate", new X509Certificate[] {
            TestX509Certificates.DEMO_CLIENT_PKI_CERTIFICATE[0], null });
    assertThat(this.converter.convert(exchange)).isNull();
  }

  @Test
  public void convertWhenEmptyX509CertificateThenReturnNull() {
    MockRequest request = new MockRequest();
    request.setAttribute("web.request.X509Certificate", new X509Certificate[0]);
    Authentication authentication = this.converter.convert(new MockServerHttpExchange(request));
    assertThat(authentication).isNull();
  }

  @Test
  void convertWhenLeafCertificateMissingThenReturnNull() {
    MockRequest request = new MockRequest();
    request.addParameter(OAuth2ParameterNames.CLIENT_ID, "client-1");
    request.setAttribute("web.request.X509Certificate", new X509Certificate[] { null });
    assertThat(this.converter.convert(new MockServerHttpExchange(request))).isNull();
  }

  @Test
  public void convertWhenMissingClientIdThenReturnNull() {
    MockRequest request = new MockRequest();
    request.setAttribute("web.request.X509Certificate",
            TestX509Certificates.DEMO_CLIENT_PKI_CERTIFICATE);
    Authentication authentication = this.converter.convert(new MockServerHttpExchange(request));
    assertThat(authentication).isNull();
  }

  @Test
  public void convertWhenMultipleClientIdThenInvalidRequestError() {
    MockRequest request = new MockRequest();
    request.setAttribute("web.request.X509Certificate",
            TestX509Certificates.DEMO_CLIENT_PKI_CERTIFICATE);
    request.addParameter(OAuth2ParameterNames.CLIENT_ID, "client-1");
    request.addParameter(OAuth2ParameterNames.CLIENT_ID, "client-2");
    assertThatExceptionOfType(OAuth2AuthenticationException.class).isThrownBy(() -> this.converter.convert(new MockServerHttpExchange(request)))
            .extracting(OAuth2AuthenticationException::getError)
            .extracting("errorCode")
            .isEqualTo(OAuth2ErrorCodes.INVALID_REQUEST);
  }

  @Test
  public void convertWhenPkiX509CertificateThenReturnClientAuthenticationToken() {
    MockRequest request = new MockRequest();
    request.setAttribute("web.request.X509Certificate",
            TestX509Certificates.DEMO_CLIENT_PKI_CERTIFICATE);
    request.addParameter(OAuth2ParameterNames.CLIENT_ID, "client-1");
    request.addParameter(OAuth2ParameterNames.GRANT_TYPE, AuthorizationGrantType.AUTHORIZATION_CODE.getValue());
    request.addParameter(OAuth2ParameterNames.CODE, "code");
    request.addParameter("custom-param-1", "custom-value-1");
    request.addParameter("custom-param-2", "custom-value-1", "custom-value-2");
    OAuth2ClientAuthenticationToken authentication = (OAuth2ClientAuthenticationToken) this.converter
            .convert(new MockServerHttpExchange(request));
    assertThat(authentication.getPrincipal()).isEqualTo("client-1");
    assertThat(authentication.getCredentials()).isEqualTo(TestX509Certificates.DEMO_CLIENT_PKI_CERTIFICATE);
    assertThat(authentication.getClientAuthenticationMethod())
            .isEqualTo(ClientAuthenticationMethod.TLS_CLIENT_AUTH);
    assertThat(authentication.getAdditionalParameters()).containsOnly(
            entry(OAuth2ParameterNames.GRANT_TYPE, AuthorizationGrantType.AUTHORIZATION_CODE.getValue()),
            entry(OAuth2ParameterNames.CODE, "code"), entry("custom-param-1", "custom-value-1"),
            entry("custom-param-2", new String[] { "custom-value-1", "custom-value-2" }));
  }

  @Test
  public void convertWhenSelfSignedX509CertificateThenReturnClientAuthenticationToken() {
    MockRequest request = new MockRequest();
    request.setAttribute("web.request.X509Certificate",
            TestX509Certificates.DEMO_CLIENT_SELF_SIGNED_CERTIFICATE);
    request.addParameter(OAuth2ParameterNames.CLIENT_ID, "client-1");
    request.addParameter(OAuth2ParameterNames.GRANT_TYPE, AuthorizationGrantType.AUTHORIZATION_CODE.getValue());
    request.addParameter(OAuth2ParameterNames.CODE, "code");
    request.addParameter("custom-param-1", "custom-value-1");
    request.addParameter("custom-param-2", "custom-value-1", "custom-value-2");
    OAuth2ClientAuthenticationToken authentication = (OAuth2ClientAuthenticationToken) this.converter
            .convert(new MockServerHttpExchange(request));
    assertThat(authentication.getPrincipal()).isEqualTo("client-1");
    assertThat(authentication.getCredentials()).isEqualTo(TestX509Certificates.DEMO_CLIENT_SELF_SIGNED_CERTIFICATE);
    assertThat(authentication.getClientAuthenticationMethod())
            .isEqualTo(ClientAuthenticationMethod.SELF_SIGNED_TLS_CLIENT_AUTH);
    assertThat(authentication.getAdditionalParameters()).containsOnly(
            entry(OAuth2ParameterNames.GRANT_TYPE, AuthorizationGrantType.AUTHORIZATION_CODE.getValue()),
            entry(OAuth2ParameterNames.CODE, "code"), entry("custom-param-1", "custom-value-1"),
            entry("custom-param-2", new String[] { "custom-value-1", "custom-value-2" }));
  }

}
