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

package infra.security.oauth2.server.authorization.oidc.web.authentication;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import infra.security.authentication.TestingAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.oauth2.core.OAuth2AuthenticationException;
import infra.security.oauth2.core.OAuth2ErrorCodes;
import infra.security.oauth2.server.authorization.oidc.authentication.OidcLogoutAuthenticationToken;
import infra.security.web.authentication.logout.LogoutHandler;
import infra.web.ServerHttpExchange;
import infra.web.mock.MockServerHttpExchange;
import infra.web.mock.MockRequest;
import infra.web.mock.MockResponse;
import infra.web.mock.MockSession;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link OidcLogoutAuthenticationSuccessHandler}.
 *
 * @author Joe Grandja
 */
public class OidcLogoutAuthenticationSuccessHandlerTests {

  private TestingAuthenticationToken principal;

  private final OidcLogoutAuthenticationSuccessHandler authenticationSuccessHandler = new OidcLogoutAuthenticationSuccessHandler();

  @BeforeEach
  public void setUp() {
    this.principal = new TestingAuthenticationToken("principal", "credentials");
    this.principal.setAuthenticated(true);
  }

  @Test
  public void setLogoutHandlerWhenNullThenThrowIllegalArgumentException() {
    // @formatter:off
		assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> this.authenticationSuccessHandler.setLogoutHandler(null))
				.withMessage("logoutHandler is required");
		// @formatter:on
  }

  @Test
  public void onAuthenticationSuccessWhenInvalidAuthenticationTypeThenThrowOAuth2AuthenticationException() {
    MockRequest request = new MockRequest();
    MockResponse response = new MockResponse();

    assertThatExceptionOfType(OAuth2AuthenticationException.class)
            .isThrownBy(
                    () -> this.authenticationSuccessHandler.onAuthenticationSuccess(new MockServerHttpExchange(request, response), this.principal))
            .extracting(OAuth2AuthenticationException::getError)
            .extracting("errorCode")
            .isEqualTo(OAuth2ErrorCodes.SERVER_ERROR);
  }

  @Test
  public void onAuthenticationSuccessWhenLogoutHandlerSetThenUsed() throws Exception {
    LogoutHandler logoutHandler = mock(LogoutHandler.class);
    this.authenticationSuccessHandler.setLogoutHandler(logoutHandler);

    MockRequest request = new MockRequest();
    MockSession session = (MockSession) request.getSession(true);
    MockResponse response = new MockResponse();

    OidcLogoutAuthenticationToken authentication = new OidcLogoutAuthenticationToken("id-token", this.principal,
            session.getId(), null, null, null);
    this.authenticationSuccessHandler.onAuthenticationSuccess(new MockServerHttpExchange(request, response), authentication);

    verify(logoutHandler).logout(any(ServerHttpExchange.class), any(Authentication.class));
  }

}
