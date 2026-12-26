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

import java.util.LinkedHashMap;
import java.util.Map;

import infra.util.Assert;
import infra.security.core.Authentication;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.ServerHttpExchange;

/**
 * Delegates to logout handlers based on matched request matchers
 *
 * @author Shazin Sadakath
 * @author Rob Winch
 */
public class DelegatingLogoutSuccessHandler implements LogoutSuccessHandler {

  private final LinkedHashMap<RequestMatcher, LogoutSuccessHandler> matcherToHandler;

  private @Nullable LogoutSuccessHandler defaultLogoutSuccessHandler;

  public DelegatingLogoutSuccessHandler(LinkedHashMap<RequestMatcher, LogoutSuccessHandler> matcherToHandler) {
    Assert.notEmpty(matcherToHandler, "matcherToHandler is required");
    this.matcherToHandler = matcherToHandler;
  }

  @Override
  public void onLogoutSuccess(ServerHttpExchange request, @Nullable Authentication authentication) throws Exception {
    for (Map.Entry<RequestMatcher, LogoutSuccessHandler> entry : this.matcherToHandler.entrySet()) {
      RequestMatcher matcher = entry.getKey();
      if (matcher.matches(request)) {
        LogoutSuccessHandler handler = entry.getValue();
        handler.onLogoutSuccess(request, authentication);
        return;
      }
    }
    if (this.defaultLogoutSuccessHandler != null) {
      this.defaultLogoutSuccessHandler.onLogoutSuccess(request, authentication);
    }
  }

  /**
   * Sets the default {@link LogoutSuccessHandler} if no other handlers available
   *
   * @param defaultLogoutSuccessHandler the defaultLogoutSuccessHandler to set
   */
  public void setDefaultLogoutSuccessHandler(LogoutSuccessHandler defaultLogoutSuccessHandler) {
    this.defaultLogoutSuccessHandler = defaultLogoutSuccessHandler;
  }

}
