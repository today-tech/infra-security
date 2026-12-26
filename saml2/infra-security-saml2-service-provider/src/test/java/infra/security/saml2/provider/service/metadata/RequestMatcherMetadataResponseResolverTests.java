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

package infra.security.saml2.provider.service.metadata;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collection;

import infra.security.saml2.Saml2Exception;
import infra.security.saml2.provider.service.registration.InMemoryRelyingPartyRegistrationRepository;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import infra.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;
import infra.security.web.servlet.TestMockHttpServletRequests;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
public final class RequestMatcherMetadataResponseResolverTests {

  @Mock
  Saml2MetadataResolver metadataFactory;

  @Test
  void saml2MetadataRegistrationIdResolveWhenMatchesThenResolves() {
    RelyingPartyRegistration registration = TestRelyingPartyRegistrations.relyingPartyRegistration().build();
    RelyingPartyRegistrationRepository registrations = new InMemoryRelyingPartyRegistrationRepository(registration);
    RequestMatcherMetadataResponseResolver resolver = new RequestMatcherMetadataResponseResolver(registrations,
            this.metadataFactory);
    String registrationId = registration.getRegistrationId();
    given(this.metadataFactory.resolve(any(Collection.class))).willReturn("metadata");
    MockRequest request = get("/saml2/metadata/" + registrationId);
    Saml2MetadataResponse response = resolver.resolve(new MockServerHttpExchange(request));
    assertThat(response.getMetadata()).isEqualTo("metadata");
    assertThat(response.getFileName()).isEqualTo("saml-" + registrationId + "-metadata.xml");
    verify(this.metadataFactory).resolve(any(Collection.class));
  }

  @Test
  void saml2MetadataResolveWhenNoMatchingRegistrationThenNull() {
    RelyingPartyRegistrationRepository registrations = mock(RelyingPartyRegistrationRepository.class);
    RequestMatcherMetadataResponseResolver resolver = new RequestMatcherMetadataResponseResolver(registrations,
            this.metadataFactory);
    MockRequest request = get("/saml2/metadata");
    Saml2MetadataResponse response = resolver.resolve(new MockServerHttpExchange(request));
    assertThat(response).isNull();
  }

  @Test
  void saml2MetadataRegistrationIdResolveWhenNoMatchingRegistrationThenException() {
    RelyingPartyRegistrationRepository registrations = mock(RelyingPartyRegistrationRepository.class);
    RequestMatcherMetadataResponseResolver resolver = new RequestMatcherMetadataResponseResolver(registrations,
            this.metadataFactory);
    MockRequest request = get("/saml2/metadata/id");
    assertThatExceptionOfType(Saml2Exception.class).isThrownBy(() -> resolver.resolve(new MockServerHttpExchange(request)));
  }

  @Test
  void resolveWhenNoRegistrationIdThenResolvesAll() {
    RelyingPartyRegistration one = withEntityId("one");
    RelyingPartyRegistration two = withEntityId("two");
    RelyingPartyRegistrationRepository registrations = new InMemoryRelyingPartyRegistrationRepository(one, two);
    RequestMatcherMetadataResponseResolver resolver = new RequestMatcherMetadataResponseResolver(registrations,
            this.metadataFactory);
    given(this.metadataFactory.resolve(any(Collection.class))).willReturn("metadata");
    MockRequest request = get("/saml2/metadata");
    Saml2MetadataResponse response = resolver.resolve(new MockServerHttpExchange(request));
    assertThat(response.getMetadata()).isEqualTo("metadata");
    assertThat(response.getFileName()).doesNotContain(one.getRegistrationId())
            .contains("saml")
            .contains("metadata.xml");
    verify(this.metadataFactory).resolve(any(Collection.class));
  }

  @Test
  void resolveWhenRequestDoesNotMatchThenNull() {
    RelyingPartyRegistrationRepository registrations = mock(RelyingPartyRegistrationRepository.class);
    RequestMatcherMetadataResponseResolver resolver = new RequestMatcherMetadataResponseResolver(registrations,
            this.metadataFactory);
    assertThat(resolver.resolve(new MockServerHttpExchange())).isNull();
  }

  // gh-13700
  @Test
  void resolveWhenNoRegistrationIdThenResolvesEntityIds() {
    RelyingPartyRegistration one = withEntityId("one");
    RelyingPartyRegistration two = withEntityId("two");
    RelyingPartyRegistrationRepository registrations = new InMemoryRelyingPartyRegistrationRepository(one, two);
    RequestMatcherMetadataResponseResolver resolver = new RequestMatcherMetadataResponseResolver(registrations,
            this.metadataFactory);
    given(this.metadataFactory.resolve(any(Collection.class))).willReturn("metadata");
    resolver.resolve(new MockServerHttpExchange(get("/saml2/metadata")));
    ArgumentCaptor<Collection<RelyingPartyRegistration>> captor = ArgumentCaptor.forClass(Collection.class);
    verify(this.metadataFactory).resolve(captor.capture());
    Collection<RelyingPartyRegistration> resolved = captor.getValue();
    assertThat(resolved).hasSize(2);
    assertThat(resolved.iterator().next().getEntityId()).isEqualTo("one");
  }

  private MockRequest get(String uri) {
    return TestMockHttpServletRequests.get(uri).build();
  }

  private RelyingPartyRegistration withEntityId(String entityId) {
    return TestRelyingPartyRegistrations.relyingPartyRegistration()
            .registrationId(entityId)
            .entityId("{registrationId}")
            .build();
  }

}
