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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.web.authentication.logout;

import org.junit.jupiter.api.Test;
import org.mockito.InOrder;

import java.util.Arrays;
import java.util.List;

import infra.security.core.Authentication;
import infra.web.ServerHttpExchange;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.BDDMockito.willThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * @author Eddú Meléndez
 * @author Rob Winch
 */
public class CompositeLogoutHandlerTests {

  @Test
  public void buildEmptyCompositeLogoutHandlerThrowsException() {
    assertThatIllegalArgumentException().isThrownBy(() -> new CompositeLogoutHandler())
            .withMessage("LogoutHandlers are required");
  }

  @Test
  public void callLogoutHandlersSuccessfullyWithArray() {
    LogoutHandler securityContextLogoutHandler = mock(SecurityContextLogoutHandler.class);
    LogoutHandler csrfLogoutHandler = mock(SecurityContextLogoutHandler.class);
    LogoutHandler handler = new CompositeLogoutHandler(securityContextLogoutHandler, csrfLogoutHandler);
    handler.logout(mock(ServerHttpExchange.class), mock(Authentication.class));
    verify(securityContextLogoutHandler, times(1)).logout(any(ServerHttpExchange.class), any(Authentication.class));
    verify(csrfLogoutHandler, times(1)).logout(any(ServerHttpExchange.class), any(Authentication.class));
  }

  @Test
  public void callLogoutHandlersSuccessfully() {
    LogoutHandler securityContextLogoutHandler = mock(SecurityContextLogoutHandler.class);
    LogoutHandler csrfLogoutHandler = mock(SecurityContextLogoutHandler.class);
    List<LogoutHandler> logoutHandlers = Arrays.asList(securityContextLogoutHandler, csrfLogoutHandler);
    LogoutHandler handler = new CompositeLogoutHandler(logoutHandlers);
    handler.logout(mock(ServerHttpExchange.class), mock(Authentication.class));
    verify(securityContextLogoutHandler, times(1)).logout(any(ServerHttpExchange.class), any(Authentication.class));
    verify(csrfLogoutHandler, times(1)).logout(any(ServerHttpExchange.class), any(Authentication.class));
  }

  @Test
  public void callLogoutHandlersThrowException() {
    LogoutHandler firstLogoutHandler = mock(LogoutHandler.class);
    LogoutHandler secondLogoutHandler = mock(LogoutHandler.class);
    willThrow(new IllegalArgumentException()).given(firstLogoutHandler)
            .logout(any(ServerHttpExchange.class), any(Authentication.class));
    List<LogoutHandler> logoutHandlers = Arrays.asList(firstLogoutHandler, secondLogoutHandler);
    LogoutHandler handler = new CompositeLogoutHandler(logoutHandlers);
    assertThatIllegalArgumentException().isThrownBy(() -> handler.logout(mock(ServerHttpExchange.class),
            mock(Authentication.class)));
    InOrder logoutHandlersInOrder = inOrder(firstLogoutHandler, secondLogoutHandler);
    logoutHandlersInOrder.verify(firstLogoutHandler, times(1))
            .logout(any(ServerHttpExchange.class), any(Authentication.class));
    logoutHandlersInOrder.verify(secondLogoutHandler, never())
            .logout(any(ServerHttpExchange.class), any(Authentication.class));
  }

}
