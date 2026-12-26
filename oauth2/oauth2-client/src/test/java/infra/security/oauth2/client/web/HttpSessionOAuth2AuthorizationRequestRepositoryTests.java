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

package infra.security.oauth2.client.web;

import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import infra.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link HttpSessionOAuth2AuthorizationRequestRepository}.
 *
 * @author Joe Grandja
 * @author Craig Andrews
 */
public class HttpSessionOAuth2AuthorizationRequestRepositoryTests {

  private HttpSessionOAuth2AuthorizationRequestRepository authorizationRequestRepository = new HttpSessionOAuth2AuthorizationRequestRepository();

  @Test
  public void loadAuthorizationRequestWhenHttpServletRequestIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> this.authorizationRequestRepository.loadAuthorizationRequest(null));
  }

  @Test
  public void loadAuthorizationRequestWhenNotSavedThenReturnNull() {
    MockRequest request = new MockRequest();
    request.addParameter(OAuth2ParameterNames.STATE, "state-1234");
    OAuth2AuthorizationRequest authorizationRequest = this.authorizationRequestRepository
            .loadAuthorizationRequest(new MockServerHttpExchange(request));
    assertThat(authorizationRequest).isNull();
  }

  @Test
  public void loadAuthorizationRequestWhenSavedThenReturnAuthorizationRequest() {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    OAuth2AuthorizationRequest authorizationRequest = createAuthorizationRequest().build();
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, new MockServerHttpExchange(request, response));
    request.addParameter(OAuth2ParameterNames.STATE, authorizationRequest.getState());
    OAuth2AuthorizationRequest loadedAuthorizationRequest = this.authorizationRequestRepository
            .loadAuthorizationRequest(new MockServerHttpExchange(request));
    assertThat(loadedAuthorizationRequest).isEqualTo(authorizationRequest);
  }

  @Test
  public void loadAuthorizationRequestWhenSavedAndStateParameterNullThenReturnNull() {
    MockRequest request = new MockRequest();
    OAuth2AuthorizationRequest authorizationRequest = createAuthorizationRequest().build();
    MockServerHttpExchange context = new MockServerHttpExchange(request);
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, context);
    assertThat(this.authorizationRequestRepository.loadAuthorizationRequest(context)).isNull();
  }

  @Test
  public void saveAuthorizationRequestWhenHttpServletRequestIsNullThenThrowIllegalArgumentException() {
    OAuth2AuthorizationRequest authorizationRequest = createAuthorizationRequest().build();
    assertThatIllegalArgumentException().isThrownBy(() -> this.authorizationRequestRepository
            .saveAuthorizationRequest(authorizationRequest, null));
  }

  @Test
  public void saveAuthorizationRequestWhenStateNullThenThrowIllegalArgumentException() {
    OAuth2AuthorizationRequest authorizationRequest = createAuthorizationRequest().state(null).build();
    assertThatIllegalArgumentException()
            .isThrownBy(() -> this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest,
                    new MockServerHttpExchange()));
  }

  @Test
  public void saveAuthorizationRequestWhenNotNullThenSaved() {
    MockRequest request = new MockRequest();
    OAuth2AuthorizationRequest authorizationRequest = createAuthorizationRequest().build();
    MockServerHttpExchange context = new MockServerHttpExchange(request);
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, context);
    request.addParameter(OAuth2ParameterNames.STATE, authorizationRequest.getState());
    OAuth2AuthorizationRequest loadedAuthorizationRequest = this.authorizationRequestRepository
            .loadAuthorizationRequest(context);
    assertThat(loadedAuthorizationRequest).isEqualTo(authorizationRequest);
  }

  @Test
  public void saveAuthorizationRequestWhenNoExistingSessionAndDistributedSessionThenSaved() {
    MockRequest request = new MockRequest();
    request.setSession(new MockDistributedHttpSession());
    OAuth2AuthorizationRequest authorizationRequest = createAuthorizationRequest().build();
    MockServerHttpExchange context = new MockServerHttpExchange(request);
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, context);
    request.addParameter(OAuth2ParameterNames.STATE, authorizationRequest.getState());
    OAuth2AuthorizationRequest loadedAuthorizationRequest = this.authorizationRequestRepository
            .loadAuthorizationRequest(context);
    assertThat(loadedAuthorizationRequest).isEqualTo(authorizationRequest);
  }

  @Test
  public void saveAuthorizationRequestWhenExistingSessionAndDistributedSessionThenSaved() {
    MockRequest request = new MockRequest();
    request.setSession(new MockDistributedHttpSession());
    OAuth2AuthorizationRequest authorizationRequest1 = createAuthorizationRequest().build();
    MockServerHttpExchange context = new MockServerHttpExchange(request);
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest1, context);
    OAuth2AuthorizationRequest authorizationRequest2 = createAuthorizationRequest().build();
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest2, context);
    request.addParameter(OAuth2ParameterNames.STATE, authorizationRequest2.getState());
    OAuth2AuthorizationRequest loadedAuthorizationRequest = this.authorizationRequestRepository
            .loadAuthorizationRequest(context);
    assertThat(loadedAuthorizationRequest).isEqualTo(authorizationRequest2);
  }

  @Test
  public void saveAuthorizationRequestWhenNullThenRemoved() {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    OAuth2AuthorizationRequest authorizationRequest = createAuthorizationRequest().build();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, context);
    request.addParameter(OAuth2ParameterNames.STATE, authorizationRequest.getState());
    this.authorizationRequestRepository.saveAuthorizationRequest(null, context);
    OAuth2AuthorizationRequest loadedAuthorizationRequest = this.authorizationRequestRepository
            .loadAuthorizationRequest(context);
    assertThat(loadedAuthorizationRequest).isNull();
  }

  @Test
  public void removeAuthorizationRequestWhenHttpServletRequestIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.authorizationRequestRepository
            .removeAuthorizationRequest(null));
  }

  @Test
  public void removeAuthorizationRequestWhenSavedThenRemoved() {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    OAuth2AuthorizationRequest authorizationRequest = createAuthorizationRequest().build();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, context);
    request.addParameter(OAuth2ParameterNames.STATE, authorizationRequest.getState());
    OAuth2AuthorizationRequest removedAuthorizationRequest = this.authorizationRequestRepository
            .removeAuthorizationRequest(context);
    OAuth2AuthorizationRequest loadedAuthorizationRequest = this.authorizationRequestRepository
            .loadAuthorizationRequest(context);
    assertThat(removedAuthorizationRequest).isNotNull();
    assertThat(loadedAuthorizationRequest).isNull();
  }

  // gh-5263
  @Test
  public void removeAuthorizationRequestWhenSavedThenRemovedFromSession() {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    OAuth2AuthorizationRequest authorizationRequest = createAuthorizationRequest().build();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    this.authorizationRequestRepository.saveAuthorizationRequest(authorizationRequest, context);
    request.addParameter(OAuth2ParameterNames.STATE, authorizationRequest.getState());
    OAuth2AuthorizationRequest removedAuthorizationRequest = this.authorizationRequestRepository
            .removeAuthorizationRequest(context);
    String sessionAttributeName = HttpSessionOAuth2AuthorizationRequestRepository.class.getName()
            + ".AUTHORIZATION_REQUEST";
    assertThat(removedAuthorizationRequest).isNotNull();
    assertThat(request.getSession().getAttribute(sessionAttributeName)).isNull();
  }

  @Test
  public void removeAuthorizationRequestWhenNotSavedThenNotRemoved() {
    MockRequest request = new MockRequest();
    request.addParameter(OAuth2ParameterNames.STATE, "state-1234");
    OAuth2AuthorizationRequest removedAuthorizationRequest = this.authorizationRequestRepository
            .removeAuthorizationRequest(new MockServerHttpExchange(request));
    assertThat(removedAuthorizationRequest).isNull();
  }

  protected OAuth2AuthorizationRequest.Builder createAuthorizationRequest() {
    return OAuth2AuthorizationRequest.authorizationCode()
            .authorizationUri("https://example.com/oauth2/authorize")
            .clientId("client-id-1234")
            .state("state-1234");
  }

  static class MockDistributedHttpSession extends MockSession {

    @Override
    public Object getAttribute(String name) {
      return wrap(super.getAttribute(name));
    }

    @Override
    public void setAttribute(String name, Object value) {
      super.setAttribute(name, wrap(value));
    }

    private Object wrap(Object object) {
      if (object instanceof Map) {
        object = new HashMap<>((Map<Object, Object>) object);
      }
      return object;
    }

  }

}
