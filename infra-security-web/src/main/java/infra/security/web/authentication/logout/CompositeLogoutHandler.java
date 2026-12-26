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

package infra.security.web.authentication.logout;

import org.jspecify.annotations.Nullable;

import java.util.Arrays;
import java.util.List;

import infra.util.Assert;
import infra.security.core.Authentication;
import infra.web.ServerHttpExchange;

/**
 * Performs a logout through all the {@link LogoutHandler} implementations. If any
 * exception is thrown by
 * {@link #logout(ServerHttpExchange, Authentication)}, no additional
 * LogoutHandler are invoked.
 *
 * @author Eddú Meléndez
 */
public final class CompositeLogoutHandler implements LogoutHandler {

  private final List<LogoutHandler> logoutHandlers;

  public CompositeLogoutHandler(LogoutHandler... logoutHandlers) {
    Assert.notEmpty(logoutHandlers, "LogoutHandlers are required");
    this.logoutHandlers = Arrays.asList(logoutHandlers);
  }

  public CompositeLogoutHandler(List<LogoutHandler> logoutHandlers) {
    Assert.notEmpty(logoutHandlers, "LogoutHandlers are required");
    this.logoutHandlers = logoutHandlers;
  }

  @Override
  public void logout(ServerHttpExchange request, @Nullable Authentication authentication) {
    for (LogoutHandler handler : this.logoutHandlers) {
      handler.logout(request, authentication);
    }
  }

}
