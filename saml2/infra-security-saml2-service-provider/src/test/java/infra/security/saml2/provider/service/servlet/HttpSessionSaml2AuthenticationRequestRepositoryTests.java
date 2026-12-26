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

package infra.security.saml2.provider.service.servlet;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.security.saml2.provider.service.authentication.AbstractSaml2AuthenticationRequest;
import infra.security.saml2.provider.service.web.HttpSessionSaml2AuthenticationRequestRepository;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * @author Marcus Da Coregio
 */
public class HttpSessionSaml2AuthenticationRequestRepositoryTests {

  private static final String IDP_SSO_URL = "https://sso-url.example.com/IDP/SSO";

  private MockRequest request;

  private MockResponse response;

  private MockServerHttpExchange context;

  private HttpSessionSaml2AuthenticationRequestRepository authenticationRequestRepository;

  @BeforeEach
  public void setup() {
    this.request = new MockRequest();
    this.response = new MockResponse();
    context = new MockServerHttpExchange(request, response);
    this.authenticationRequestRepository = new HttpSessionSaml2AuthenticationRequestRepository();
  }

  @Test
  public void loadAuthenticationRequestWhenInvalidSessionThenNull() {
    AbstractSaml2AuthenticationRequest authenticationRequest = this.authenticationRequestRepository
            .loadAuthenticationRequest(context);
    assertThat(authenticationRequest).isNull();
  }

  @Test
  public void loadAuthenticationRequestWhenNoAttributeInSessionThenNull() {
    this.request.getSession();
    AbstractSaml2AuthenticationRequest authenticationRequest = this.authenticationRequestRepository
            .loadAuthenticationRequest(context);
    assertThat(authenticationRequest).isNull();
  }

  @Test
  public void loadAuthenticationRequestWhenAttributeInSessionThenReturnsAuthenticationRequest() {
    AbstractSaml2AuthenticationRequest mockAuthenticationRequest = mock(AbstractSaml2AuthenticationRequest.class);
    given(mockAuthenticationRequest.getAuthenticationRequestUri()).willReturn(IDP_SSO_URL);
    this.request.getSession();
    this.authenticationRequestRepository.saveAuthenticationRequest(mockAuthenticationRequest, context);
    AbstractSaml2AuthenticationRequest authenticationRequest = this.authenticationRequestRepository
            .loadAuthenticationRequest(this.context);
    assertThat(authenticationRequest.getAuthenticationRequestUri()).isEqualTo(IDP_SSO_URL);
  }

  @Test
  public void saveAuthenticationRequestWhenSessionDontExistsThenCreateAndSave() {
    AbstractSaml2AuthenticationRequest mockAuthenticationRequest = mock(AbstractSaml2AuthenticationRequest.class);
    this.authenticationRequestRepository.saveAuthenticationRequest(mockAuthenticationRequest, context);
    AbstractSaml2AuthenticationRequest authenticationRequest = this.authenticationRequestRepository
            .loadAuthenticationRequest(this.context);
    assertThat(authenticationRequest).isNotNull();
  }

  @Test
  public void saveAuthenticationRequestWhenSessionExistsThenSave() {
    AbstractSaml2AuthenticationRequest mockAuthenticationRequest = mock(AbstractSaml2AuthenticationRequest.class);
    this.request.getSession();
    this.authenticationRequestRepository.saveAuthenticationRequest(mockAuthenticationRequest, context);
    AbstractSaml2AuthenticationRequest authenticationRequest = this.authenticationRequestRepository
            .loadAuthenticationRequest(this.context);
    assertThat(authenticationRequest).isNotNull();
  }

  @Test
  public void saveAuthenticationRequestWhenNullAuthenticationRequestThenDontSave() {
    this.request.getSession();
    this.authenticationRequestRepository.saveAuthenticationRequest(null, context);
    AbstractSaml2AuthenticationRequest authenticationRequest = this.authenticationRequestRepository
            .loadAuthenticationRequest(this.context);
    assertThat(authenticationRequest).isNull();
  }

  @Test
  public void removeAuthenticationRequestWhenInvalidSessionThenReturnNull() {
    AbstractSaml2AuthenticationRequest authenticationRequest = this.authenticationRequestRepository
            .removeAuthenticationRequest(context);
    assertThat(authenticationRequest).isNull();
  }

  @Test
  public void removeAuthenticationRequestWhenAttributeInSessionThenRemoveAuthenticationRequest() {
    AbstractSaml2AuthenticationRequest mockAuthenticationRequest = mock(AbstractSaml2AuthenticationRequest.class);
    given(mockAuthenticationRequest.getAuthenticationRequestUri()).willReturn(IDP_SSO_URL);
    this.request.getSession();
    this.authenticationRequestRepository.saveAuthenticationRequest(mockAuthenticationRequest, context);
    AbstractSaml2AuthenticationRequest authenticationRequest = this.authenticationRequestRepository
            .removeAuthenticationRequest(context);
    AbstractSaml2AuthenticationRequest authenticationRequestAfterRemove = this.authenticationRequestRepository
            .loadAuthenticationRequest(this.context);
    assertThat(authenticationRequest.getAuthenticationRequestUri()).isEqualTo(IDP_SSO_URL);
    assertThat(authenticationRequestAfterRemove).isNull();
  }

  @Test
  public void removeAuthenticationRequestWhenValidSessionNoAttributeThenReturnsNull() {
    MockSession session = mock(MockSession.class);
    MockRequest request = new MockRequest();
    request.setSession(session);
    AbstractSaml2AuthenticationRequest authenticationRequest = this.authenticationRequestRepository
            .removeAuthenticationRequest(new MockServerHttpExchange(request, this.response));
    verify(session).getAttribute(anyString());
    assertThat(authenticationRequest).isNull();
  }

}
