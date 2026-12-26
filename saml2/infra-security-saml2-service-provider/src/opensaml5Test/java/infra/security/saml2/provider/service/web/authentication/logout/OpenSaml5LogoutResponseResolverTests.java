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

package infra.security.saml2.provider.service.web.authentication.logout;

import org.junit.jupiter.api.Test;
import org.opensaml.saml.saml2.core.LogoutRequest;

import java.util.function.Consumer;

import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.saml2.core.Saml2ParameterNames;
import infra.security.saml2.provider.service.authentication.TestOpenSamlObjects;
import infra.security.saml2.provider.service.authentication.logout.Saml2LogoutResponse;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;
import infra.security.saml2.provider.service.web.RelyingPartyRegistrationResolver;
import infra.security.saml2.provider.service.web.authentication.logout.OpenSaml5LogoutResponseResolver.LogoutResponseParameters;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link OpenSaml5LogoutResponseResolver}
 */
class OpenSaml5LogoutResponseResolverTests {

  private final OpenSamlOperations saml = new OpenSaml5Template();

  RelyingPartyRegistrationResolver relyingPartyRegistrationResolver = mock(RelyingPartyRegistrationResolver.class);

  @Test
  public void resolveWhenCustomParametersConsumerThenUses() {
    OpenSaml5LogoutResponseResolver logoutResponseResolver = new OpenSaml5LogoutResponseResolver(relyingPartyRegistrationResolver);
    Consumer<LogoutResponseParameters> parametersConsumer = mock();
    logoutResponseResolver.setParametersConsumer(parametersConsumer);

    MockRequest request = new MockRequest();
    RelyingPartyRegistration registration = TestRelyingPartyRegistrations.relyingPartyRegistration()
            .assertingPartyMetadata(party -> party.singleLogoutServiceResponseLocation("https://ap.example.com/logout"))
            .build();
    Authentication authentication = new TestingAuthenticationToken("user", "password");
    LogoutRequest logoutRequest = TestOpenSamlObjects.assertingPartyLogoutRequest(registration);
    request.setParameter(Saml2ParameterNames.SAML_REQUEST,
            Saml2Utils.samlEncode(Saml2Utils.samlDeflate(this.saml.serialize(logoutRequest).serialize())));

    given(this.relyingPartyRegistrationResolver.resolve(any(), any())).willReturn(registration);

    Saml2LogoutResponse logoutResponse = logoutResponseResolver.resolve(new MockServerHttpExchange(request), authentication);
    assertThat(logoutResponse).isNotNull();
    verify(parametersConsumer).accept(any());
  }

  @Test
  public void setParametersConsumerWhenNullThenIllegalArgument() {
    OpenSaml5LogoutRequestResolver logoutRequestResolver = new OpenSaml5LogoutRequestResolver(
            this.relyingPartyRegistrationResolver);
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> logoutRequestResolver.setParametersConsumer(null));
  }

}
