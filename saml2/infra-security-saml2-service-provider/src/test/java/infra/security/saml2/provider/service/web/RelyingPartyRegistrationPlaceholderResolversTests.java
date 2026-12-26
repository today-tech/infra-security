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

package infra.security.saml2.provider.service.web;

import org.junit.jupiter.api.Test;

import infra.http.server.RequestPath;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;

import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;
import infra.security.saml2.provider.service.web.RelyingPartyRegistrationPlaceholderResolvers.UriResolver;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;

/**
 * Tests for {@link RelyingPartyRegistrationPlaceholderResolvers}
 */
public class RelyingPartyRegistrationPlaceholderResolversTests {

  @Test
  void uriResolverGivenRequestCreatesResolver() {
    MockRequest request = new MockRequest();
    MockServerHttpExchange context = new MockServerHttpExchange(request);
    UriResolver uriResolver = RelyingPartyRegistrationPlaceholderResolvers.uriResolver(context);
    String resolved = uriResolver.resolve("{baseUrl}/extension");
    assertThat(resolved).isEqualTo("http://localhost/extension");
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> uriResolver.resolve("{baseUrl}/extension/{registrationId}"));
  }

  @Test
  void uriResolverGivenRequestAndRegistrationCreatesResolver() {
    MockRequest request = new MockRequest();
    RelyingPartyRegistration registration = TestRelyingPartyRegistrations.relyingPartyRegistration()
            .entityId("http://sp.example.org")
            .build();
    MockServerHttpExchange context = new MockServerHttpExchange(request);
    UriResolver uriResolver = RelyingPartyRegistrationPlaceholderResolvers.uriResolver(context, registration);
    String resolved = uriResolver.resolve("{baseUrl}/extension/{registrationId}");
    assertThat(resolved).isEqualTo("http://localhost/extension/simplesamlphp");
    resolved = uriResolver.resolve("{relyingPartyEntityId}/extension");
    assertThat(resolved).isEqualTo("http://sp.example.org/extension");
  }

  @Test
  void uriResolverGivenRequestWithContextPathUsesContextPathAsBasePath() {
    ServerHttpExchange request = mock(ServerHttpExchange.class);
    given(request.getScheme()).willReturn("http");
    given(request.getServerName()).willReturn("localhost");
    given(request.getServerPort()).willReturn(80);
    given(request.getRequestPath())
            .willReturn(RequestPath.parse("/app/saml2/service-provider-metadata/simplesamlphp", "/app"));
    UriResolver uriResolver = RelyingPartyRegistrationPlaceholderResolvers.uriResolver(request);

    assertThat(uriResolver.resolve("{baseUrl}/extension")).isEqualTo("http://localhost/app/extension");
  }

}
