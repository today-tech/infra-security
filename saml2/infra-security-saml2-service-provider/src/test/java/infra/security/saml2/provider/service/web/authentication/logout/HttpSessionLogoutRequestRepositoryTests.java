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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.util.HashMap;
import java.util.Map;

import infra.security.saml2.core.Saml2ParameterNames;
import infra.security.saml2.provider.service.authentication.logout.Saml2LogoutRequest;
import infra.security.saml2.provider.service.registration.RelyingPartyRegistration;
import infra.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link HttpSessionLogoutRequestRepository}
 */
public class HttpSessionLogoutRequestRepositoryTests {

  HttpSessionLogoutRequestRepository logoutRequestRepository = new HttpSessionLogoutRequestRepository();

  @Test
  public void loadLogoutRequestWhenHttpServletRequestIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.logoutRequestRepository.loadLogoutRequest(null));
  }

  @Test
  public void loadLogoutRequestWhenNotSavedThenReturnNull() {
    MockRequest request = new MockRequest();
    request.addParameter(Saml2ParameterNames.RELAY_STATE, "state-1234");
    Saml2LogoutRequest logoutRequest = this.logoutRequestRepository.loadLogoutRequest(new MockServerHttpExchange(request));
    assertThat(logoutRequest).isNull();
  }

  @Test
  public void loadLogoutRequestWhenSavedThenReturnLogoutRequest() {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    Saml2LogoutRequest logoutRequest = createLogoutRequest().build();
    this.logoutRequestRepository.saveLogoutRequest(logoutRequest, new MockServerHttpExchange(request, response));
    request.addParameter(Saml2ParameterNames.RELAY_STATE, logoutRequest.getRelayState());
    Saml2LogoutRequest loadedLogoutRequest = this.logoutRequestRepository.loadLogoutRequest(new MockServerHttpExchange(request));
    assertThat(loadedLogoutRequest).isEqualTo(logoutRequest);
  }

  @Test
  public void loadLogoutRequestWhenMultipleSavedThenReplacesLogoutRequest() {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    MockServerHttpExchange context = new MockServerHttpExchange(request, response);
    Saml2LogoutRequest one = createLogoutRequest().relayState("state-1122").build();
    this.logoutRequestRepository.saveLogoutRequest(one, context);
    Saml2LogoutRequest two = createLogoutRequest().relayState("state-3344").build();
    this.logoutRequestRepository.saveLogoutRequest(two, context);
    request.setParameter(Saml2ParameterNames.RELAY_STATE, one.getRelayState());
    assertThat(this.logoutRequestRepository.loadLogoutRequest(context)).isNull();
    request.setParameter(Saml2ParameterNames.RELAY_STATE, two.getRelayState());
    assertThat(this.logoutRequestRepository.loadLogoutRequest(new MockServerHttpExchange(request, response))).isEqualTo(two);
  }

  @Test
  void serializeAndDeserializeSaml2LogoutRequest() throws IOException, ClassNotFoundException {
    Saml2LogoutRequest requestToSerialize = createLogoutRequest().relayState("state-serialized").build();
    byte[] data;
    try (ByteArrayOutputStream outputStream = new ByteArrayOutputStream();
            ObjectOutputStream objectOutputStream = new ObjectOutputStream(outputStream)) {
      objectOutputStream.writeObject(requestToSerialize);
      data = outputStream.toByteArray();
    }

    try (ByteArrayInputStream inputStream = new ByteArrayInputStream(data);
            ObjectInputStream objectInputStream = new ObjectInputStream(inputStream)) {
      Saml2LogoutRequest deserializedRequest = (Saml2LogoutRequest) objectInputStream.readObject();
      assertThat(requestToSerialize.getRelayState()).isEqualTo(deserializedRequest.getRelayState());
    }
  }

  @Test
  public void loadLogoutRequestWhenSavedAndStateParameterNullThenReturnNull() {
    MockRequest request = new MockRequest();
    Saml2LogoutRequest logoutRequest = createLogoutRequest().build();

    MockServerHttpExchange context = new MockServerHttpExchange(request);

    this.logoutRequestRepository.saveLogoutRequest(logoutRequest, context);
    assertThat(this.logoutRequestRepository.loadLogoutRequest(context)).isNull();
  }

  @Test
  public void saveLogoutRequestWhenHttpServletRequestIsNullThenThrowIllegalArgumentException() {
    Saml2LogoutRequest logoutRequest = createLogoutRequest().build();
    assertThatIllegalArgumentException().isThrownBy(() -> this.logoutRequestRepository
            .saveLogoutRequest(logoutRequest, null));
  }

  @Test
  public void saveLogoutRequestWhenStateNullThenThrowIllegalArgumentException() {
    Saml2LogoutRequest logoutRequest = createLogoutRequest().relayState(null).build();
    assertThatIllegalArgumentException().isThrownBy(() -> this.logoutRequestRepository
            .saveLogoutRequest(logoutRequest, new MockServerHttpExchange()));
  }

  @Test
  public void saveLogoutRequestWhenNotNullThenSaved() {
    MockRequest request = new MockRequest();
    Saml2LogoutRequest logoutRequest = createLogoutRequest().build();
    this.logoutRequestRepository.saveLogoutRequest(logoutRequest, new MockServerHttpExchange(request));
    request.addParameter(Saml2ParameterNames.RELAY_STATE, logoutRequest.getRelayState());
    Saml2LogoutRequest loadedLogoutRequest = this.logoutRequestRepository.loadLogoutRequest(new MockServerHttpExchange(request));
    assertThat(loadedLogoutRequest).isEqualTo(logoutRequest);
  }

  @Test
  public void saveLogoutRequestWhenNoExistingSessionAndDistributedSessionThenSaved() {
    MockRequest request = new MockRequest();
    request.setSession(new MockDistributedHttpSession());
    Saml2LogoutRequest logoutRequest = createLogoutRequest().build();
    MockServerHttpExchange context = new MockServerHttpExchange(request);
    this.logoutRequestRepository.saveLogoutRequest(logoutRequest, context);
    request.addParameter(Saml2ParameterNames.RELAY_STATE, logoutRequest.getRelayState());
    Saml2LogoutRequest loadedLogoutRequest = this.logoutRequestRepository.loadLogoutRequest(context);
    assertThat(loadedLogoutRequest).isEqualTo(logoutRequest);
  }

  @Test
  public void saveLogoutRequestWhenExistingSessionAndDistributedSessionThenSaved() {
    MockRequest request = new MockRequest();
    request.setSession(new MockDistributedHttpSession());
    Saml2LogoutRequest logoutRequest1 = createLogoutRequest().build();
    this.logoutRequestRepository.saveLogoutRequest(logoutRequest1, new MockServerHttpExchange(request));
    Saml2LogoutRequest logoutRequest2 = createLogoutRequest().build();
    this.logoutRequestRepository.saveLogoutRequest(logoutRequest2, new MockServerHttpExchange(request));
    request.addParameter(Saml2ParameterNames.RELAY_STATE, logoutRequest2.getRelayState());
    Saml2LogoutRequest loadedLogoutRequest = this.logoutRequestRepository.loadLogoutRequest(new MockServerHttpExchange(request));
    assertThat(loadedLogoutRequest).isEqualTo(logoutRequest2);
  }

  @Test
  public void saveLogoutRequestWhenNullThenRemoved() {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    Saml2LogoutRequest logoutRequest = createLogoutRequest().build();
    this.logoutRequestRepository.saveLogoutRequest(logoutRequest, new MockServerHttpExchange(request, response));
    request.addParameter(Saml2ParameterNames.RELAY_STATE, logoutRequest.getRelayState());
    this.logoutRequestRepository.saveLogoutRequest(null, new MockServerHttpExchange(request, response));
    Saml2LogoutRequest loadedLogoutRequest = this.logoutRequestRepository.loadLogoutRequest(new MockServerHttpExchange(request));
    assertThat(loadedLogoutRequest).isNull();
  }

  @Test
  public void removeLogoutRequestWhenHttpServletRequestIsNullThenThrowIllegalArgumentException() {
    assertThatIllegalArgumentException()
            .isThrownBy(() -> this.logoutRequestRepository.removeLogoutRequest(null));
  }

  @Test
  public void removeLogoutRequestWhenSavedThenRemoved() {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    Saml2LogoutRequest logoutRequest = createLogoutRequest().build();
    this.logoutRequestRepository.saveLogoutRequest(logoutRequest, new MockServerHttpExchange(request, response));
    request.addParameter(Saml2ParameterNames.RELAY_STATE, logoutRequest.getRelayState());
    Saml2LogoutRequest removedLogoutRequest = this.logoutRequestRepository.removeLogoutRequest(new MockServerHttpExchange(request, response));
    Saml2LogoutRequest loadedLogoutRequest = this.logoutRequestRepository.loadLogoutRequest(new MockServerHttpExchange(request));
    assertThat(removedLogoutRequest).isNotNull();
    assertThat(loadedLogoutRequest).isNull();
  }

  @Test
  public void removeLogoutRequestWhenSavedThenRemovedFromSession() {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();
    Saml2LogoutRequest logoutRequest = createLogoutRequest().build();
    this.logoutRequestRepository.saveLogoutRequest(logoutRequest, new MockServerHttpExchange(request, response));
    request.addParameter(Saml2ParameterNames.RELAY_STATE, logoutRequest.getRelayState());
    Saml2LogoutRequest removedLogoutRequest = this.logoutRequestRepository.removeLogoutRequest(new MockServerHttpExchange(request, response));
    String sessionAttributeName = HttpSessionLogoutRequestRepository.class.getName() + ".AUTHORIZATION_REQUEST";
    assertThat(removedLogoutRequest).isNotNull();
    assertThat(request.getSession().getAttribute(sessionAttributeName)).isNull();
  }

  @Test
  public void removeLogoutRequestWhenNotSavedThenNotRemoved() {
    MockRequest request = new MockRequest();
    request.addParameter(Saml2ParameterNames.RELAY_STATE, "state-1234");
    MockResponse response = new MockResponse();
    Saml2LogoutRequest removedLogoutRequest = this.logoutRequestRepository.removeLogoutRequest(new MockServerHttpExchange(request, response));
    assertThat(removedLogoutRequest).isNull();
  }

  private Saml2LogoutRequest.Builder createLogoutRequest() {
    RelyingPartyRegistration registration = TestRelyingPartyRegistrations.full().build();
    return Saml2LogoutRequest.withRelyingPartyRegistration(registration)
            .samlRequest("request")
            .id("id")
            .parameters((params) -> params.put(Saml2ParameterNames.RELAY_STATE, "state-1234"));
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
