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

package infra.security.web.authentication.session;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Arrays;
import java.util.Collections;
import java.util.Date;

import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.session.SessionInformation;
import infra.security.core.session.SessionRegistry;
import infra.web.mock.MockRequest;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * @author Rob Winch
 * @author Claudenir Freitas
 *
 */
@ExtendWith(MockitoExtension.class)
public class ConcurrentSessionControlAuthenticationStrategyTests {

  @Mock
  private SessionRegistry sessionRegistry;

  private Authentication authentication;

  private MockRequest request;

  private MockResponse response;

  private SessionInformation sessionInformation;

  private ConcurrentSessionControlAuthenticationStrategy strategy;

  @BeforeEach
  public void setup() {
    this.authentication = new TestingAuthenticationToken("user", "password", "ROLE_USER");
    this.request = new MockRequest();
    this.response = new MockResponse();
    this.sessionInformation = new SessionInformation(this.authentication.getPrincipal(), "unique",
            new Date(1374766134216L));
    this.strategy = new ConcurrentSessionControlAuthenticationStrategy(this.sessionRegistry);
  }

  @Test
  public void constructorNullRegistry() {
    assertThatIllegalArgumentException().isThrownBy(() -> new ConcurrentSessionControlAuthenticationStrategy(null));
  }

  @Test
  public void noRegisteredSession() {
    given(this.sessionRegistry.getAllSessions(any(), anyBoolean()))
            .willReturn(Collections.<SessionInformation>emptyList());
    this.strategy.setMaximumSessions(1);
    this.strategy.setExceptionIfMaximumExceeded(true);
    this.strategy.onAuthentication(this.authentication, new MockServerHttpExchange(request, response));
    // no exception
  }

  @Test
  public void maxSessionsSameSessionId() {
    MockSession session = new MockSession(this.sessionInformation.getSessionId());
    this.request.setSession(session);
    given(this.sessionRegistry.getAllSessions(any(), anyBoolean()))
            .willReturn(Collections.<SessionInformation>singletonList(this.sessionInformation));
    this.strategy.setMaximumSessions(1);
    this.strategy.setExceptionIfMaximumExceeded(true);
    this.strategy.onAuthentication(this.authentication, new MockServerHttpExchange(request, response));
    // no exception
  }

  @Test
  public void maxSessionsWithException() {
    given(this.sessionRegistry.getAllSessions(any(), anyBoolean()))
            .willReturn(Collections.<SessionInformation>singletonList(this.sessionInformation));
    this.strategy.setMaximumSessions(1);
    this.strategy.setExceptionIfMaximumExceeded(true);
    assertThatExceptionOfType(SessionAuthenticationException.class)
            .isThrownBy(() -> this.strategy.onAuthentication(this.authentication, new MockServerHttpExchange(request, response)));
  }

  @Test
  public void maxSessionsExpireExistingUser() {
    given(this.sessionRegistry.getAllSessions(any(), anyBoolean()))
            .willReturn(Collections.<SessionInformation>singletonList(this.sessionInformation));
    this.strategy.setMaximumSessions(1);
    this.strategy.onAuthentication(this.authentication, new MockServerHttpExchange(request, response));
    assertThat(this.sessionInformation.isExpired()).isTrue();
  }

  @Test
  public void maxSessionsExpireLeastRecentExistingUser() {
    SessionInformation moreRecentSessionInfo = new SessionInformation(this.authentication.getPrincipal(), "unique",
            new Date(1374766999999L));
    given(this.sessionRegistry.getAllSessions(any(), anyBoolean()))
            .willReturn(Arrays.<SessionInformation>asList(moreRecentSessionInfo, this.sessionInformation));
    this.strategy.setMaximumSessions(2);
    this.strategy.onAuthentication(this.authentication, new MockServerHttpExchange(request, response));
    assertThat(this.sessionInformation.isExpired()).isTrue();
  }

  @Test
  public void onAuthenticationWhenMaxSessionsExceededByTwoThenTwoSessionsExpired() {
    SessionInformation oldestSessionInfo = new SessionInformation(this.authentication.getPrincipal(), "unique1",
            new Date(1374766134214L));
    SessionInformation secondOldestSessionInfo = new SessionInformation(this.authentication.getPrincipal(),
            "unique2", new Date(1374766134215L));
    given(this.sessionRegistry.getAllSessions(any(), anyBoolean())).willReturn(
            Arrays.<SessionInformation>asList(oldestSessionInfo, secondOldestSessionInfo, this.sessionInformation));
    this.strategy.setMaximumSessions(2);
    this.strategy.onAuthentication(this.authentication, new MockServerHttpExchange(request, response));
    assertThat(oldestSessionInfo.isExpired()).isTrue();
    assertThat(secondOldestSessionInfo.isExpired()).isTrue();
    assertThat(this.sessionInformation.isExpired()).isFalse();
  }

  @Test
  public void setMaximumSessionsWithNullValue() {
    assertThatExceptionOfType(IllegalArgumentException.class)
            .isThrownBy(() -> this.strategy.setMaximumSessions(null))
            .withMessage("sessionLimit is required");
  }

  @Test
  public void noRegisteredSessionUsingSessionLimit() {
    given(this.sessionRegistry.getAllSessions(any(), anyBoolean())).willReturn(Collections.emptyList());
    this.strategy.setMaximumSessions(SessionLimit.of(1));
    this.strategy.setExceptionIfMaximumExceeded(true);
    this.strategy.onAuthentication(this.authentication, new MockServerHttpExchange(request, response));
    // no exception
  }

  @Test
  public void maxSessionsSameSessionIdUsingSessionLimit() {
    MockSession session = new MockSession(this.sessionInformation.getSessionId());
    this.request.setSession(session);
    given(this.sessionRegistry.getAllSessions(any(), anyBoolean()))
            .willReturn(Collections.singletonList(this.sessionInformation));
    this.strategy.setMaximumSessions(SessionLimit.of(1));
    this.strategy.setExceptionIfMaximumExceeded(true);
    this.strategy.onAuthentication(this.authentication, new MockServerHttpExchange(request, response));
    // no exception
  }

  @Test
  public void maxSessionsWithExceptionUsingSessionLimit() {
    given(this.sessionRegistry.getAllSessions(any(), anyBoolean()))
            .willReturn(Collections.singletonList(this.sessionInformation));
    this.strategy.setMaximumSessions(SessionLimit.of(1));
    this.strategy.setExceptionIfMaximumExceeded(true);
    assertThatExceptionOfType(SessionAuthenticationException.class)
            .isThrownBy(() -> this.strategy.onAuthentication(this.authentication, new MockServerHttpExchange(request, response)));
  }

  @Test
  public void maxSessionsExpireExistingUserUsingSessionLimit() {
    given(this.sessionRegistry.getAllSessions(any(), anyBoolean()))
            .willReturn(Collections.singletonList(this.sessionInformation));
    this.strategy.setMaximumSessions(SessionLimit.of(1));
    this.strategy.onAuthentication(this.authentication, new MockServerHttpExchange(request, response));
    assertThat(this.sessionInformation.isExpired()).isTrue();
  }

  @Test
  public void maxSessionsExpireLeastRecentExistingUserUsingSessionLimit() {
    SessionInformation moreRecentSessionInfo = new SessionInformation(this.authentication.getPrincipal(), "unique",
            new Date(1374766999999L));
    given(this.sessionRegistry.getAllSessions(any(), anyBoolean()))
            .willReturn(Arrays.asList(moreRecentSessionInfo, this.sessionInformation));
    this.strategy.setMaximumSessions(SessionLimit.of(2));
    this.strategy.onAuthentication(this.authentication, new MockServerHttpExchange(request, response));
    assertThat(this.sessionInformation.isExpired()).isTrue();
  }

  @Test
  public void onAuthenticationWhenMaxSessionsExceededByTwoThenTwoSessionsExpiredUsingSessionLimit() {
    SessionInformation oldestSessionInfo = new SessionInformation(this.authentication.getPrincipal(), "unique1",
            new Date(1374766134214L));
    SessionInformation secondOldestSessionInfo = new SessionInformation(this.authentication.getPrincipal(),
            "unique2", new Date(1374766134215L));
    given(this.sessionRegistry.getAllSessions(any(), anyBoolean()))
            .willReturn(Arrays.asList(oldestSessionInfo, secondOldestSessionInfo, this.sessionInformation));
    this.strategy.setMaximumSessions(SessionLimit.of(2));
    this.strategy.onAuthentication(this.authentication, new MockServerHttpExchange(request, response));
    assertThat(oldestSessionInfo.isExpired()).isTrue();
    assertThat(secondOldestSessionInfo.isExpired()).isTrue();
    assertThat(this.sessionInformation.isExpired()).isFalse();
  }

  @Test
  public void onAuthenticationWhenSessionLimitIsUnlimited() {
    this.strategy.setMaximumSessions(SessionLimit.UNLIMITED);
    this.strategy.onAuthentication(this.authentication, new MockServerHttpExchange(request, response));
    verifyNoInteractions(this.sessionRegistry);
  }

  @Test
  public void setMessageSourceNull() {
    assertThatIllegalArgumentException().isThrownBy(() -> this.strategy.setMessageSource(null));
  }

}
