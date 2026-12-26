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

import infra.cache.Cache;
import infra.cache.concurrent.ConcurrentMapCache;
import infra.security.saml2.core.Saml2ParameterNames;
import infra.security.saml2.provider.service.authentication.AbstractSaml2AuthenticationRequest;
import infra.security.saml2.provider.service.authentication.Saml2PostAuthenticationRequest;
import infra.security.saml2.provider.service.authentication.TestSaml2PostAuthenticationRequests;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link CacheSaml2AuthenticationRequestRepository}
 */
class CacheSaml2AuthenticationRequestRepositoryTests {

  CacheSaml2AuthenticationRequestRepository repository = new CacheSaml2AuthenticationRequestRepository();

  @Test
  void loadAuthenticationRequestWhenCachedThenReturns() {
    MockRequest request = new MockRequest();
    MockServerHttpExchange context = new MockServerHttpExchange(request);

    request.setParameter(Saml2ParameterNames.RELAY_STATE, "test");
    Saml2PostAuthenticationRequest authenticationRequest = TestSaml2PostAuthenticationRequests.create();
    this.repository.saveAuthenticationRequest(authenticationRequest, context);
    assertThat(this.repository.loadAuthenticationRequest(context)).isEqualTo(authenticationRequest);
    this.repository.removeAuthenticationRequest(context);
    assertThat(this.repository.loadAuthenticationRequest(context)).isNull();
  }

  @Test
  void loadAuthenticationRequestWhenNoRelayStateThenException() {
    MockRequest request = new MockRequest();
    MockServerHttpExchange context = new MockServerHttpExchange(request);
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> this.repository.loadAuthenticationRequest(context));
  }

  @Test
  void saveAuthenticationRequestWhenNoRelayStateThenException() {
    MockRequest request = new MockRequest();
    MockServerHttpExchange context = new MockServerHttpExchange(request);
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> this.repository.saveAuthenticationRequest(null, context));
  }

  @Test
  void removeAuthenticationRequestWhenNoRelayStateThenException() {
    MockRequest request = new MockRequest();
    MockServerHttpExchange context = new MockServerHttpExchange(request);
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> this.repository.removeAuthenticationRequest(context));
  }

  @Test
  void repositoryWhenCustomCacheThenUses() {
    CacheSaml2AuthenticationRequestRepository repository = new CacheSaml2AuthenticationRequestRepository();
    Cache cache = spy(new ConcurrentMapCache("requests"));
    repository.setCache(cache);
    MockRequest request = new MockRequest();
    request.setParameter(Saml2ParameterNames.RELAY_STATE, "test");

    MockServerHttpExchange context = new MockServerHttpExchange(request);

    Saml2PostAuthenticationRequest authenticationRequest = TestSaml2PostAuthenticationRequests.create();
    repository.saveAuthenticationRequest(authenticationRequest, context);
    verify(cache).put(eq("test"), any());
    repository.loadAuthenticationRequest(context);
    verify(cache).get("test", AbstractSaml2AuthenticationRequest.class);
    repository.removeAuthenticationRequest(context);
    verify(cache).evict("test");
  }

}
