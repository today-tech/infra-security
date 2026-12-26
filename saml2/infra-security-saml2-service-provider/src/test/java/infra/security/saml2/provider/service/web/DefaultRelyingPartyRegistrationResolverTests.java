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

import infra.security.saml2.provider.service.registration.InMemoryRelyingPartyRegistrationRepository;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import infra.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link DefaultRelyingPartyRegistrationResolver}
 */
public class DefaultRelyingPartyRegistrationResolverTests {

  private final RelyingPartyRegistration registration = TestRelyingPartyRegistrations.relyingPartyRegistration()
          .build();

  private final RelyingPartyRegistrationRepository repository = new InMemoryRelyingPartyRegistrationRepository(
          this.registration);

  private final DefaultRelyingPartyRegistrationResolver resolver = new DefaultRelyingPartyRegistrationResolver(
          this.repository);

  @Test
  public void resolveWhenRequestContainsRegistrationIdThenResolves() {
    MockRequest request = new MockRequest("GET", "/some/path/" + this.registration.getRegistrationId());
    RelyingPartyRegistration registration = this.resolver.convert(new MockServerHttpExchange(request));
    assertThat(registration).isNotNull();
    assertThat(registration.getRegistrationId()).isEqualTo(this.registration.getRegistrationId());
    assertThat(registration.getEntityId())
            .isEqualTo("http://localhost/saml2/service-provider-metadata/" + this.registration.getRegistrationId());
    assertThat(registration.getAssertionConsumerServiceLocation())
            .isEqualTo("http://localhost/login/saml2/sso/" + this.registration.getRegistrationId());
    assertThat(registration.getSingleLogoutServiceLocation()).isEqualTo("http://localhost/logout/saml2/slo");
    assertThat(registration.getSingleLogoutServiceResponseLocation())
            .isEqualTo("http://localhost/logout/saml2/slo");
  }

  @Test
  public void resolveWhenRequestContainsInvalidRegistrationIdThenNull() {
    MockRequest request = new MockRequest();
    request.setRequestURI("/some/path/not-" + this.registration.getRegistrationId());
    RelyingPartyRegistration registration = this.resolver.convert(new MockServerHttpExchange(request));
    assertThat(registration).isNull();
  }

  @Test
  public void resolveWhenRequestIsMissingRegistrationIdThenNull() {
    MockRequest request = new MockRequest();
    RelyingPartyRegistration registration = this.resolver.convert(new MockServerHttpExchange(request));
    assertThat(registration).isNull();
  }

  @Test
  public void constructorWhenNullRelyingPartyRegistrationThenIllegalArgument() {
    assertThatIllegalArgumentException().isThrownBy(() -> new DefaultRelyingPartyRegistrationResolver(null));
  }

}
