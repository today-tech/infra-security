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

import org.jspecify.annotations.Nullable;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

import infra.http.ResponseCookie;
import infra.util.Assert;
import infra.security.core.Authentication;
import infra.security.web.util.UrlUtils;
import infra.web.ServerHttpExchange;

/**
 * A logout handler which clears either - A defined list of cookie names, using the
 * context path as the cookie path OR - A given list of Cookies
 *
 * @author Luke Taylor
 * @author Onur Kagan Ozcan
 */
public final class CookieClearingLogoutHandler implements LogoutHandler {

  private final List<Function<ServerHttpExchange, ResponseCookie>> cookiesToClear;

  public CookieClearingLogoutHandler(String... cookiesToClear) {
    Assert.notNull(cookiesToClear, "List of cookies is required");
    List<Function<ServerHttpExchange, ResponseCookie>> cookieList = new ArrayList<>();
    for (String cookieName : cookiesToClear) {
      cookieList.add((request) -> ResponseCookie.builder(cookieName, null)
          .path(UrlUtils.getCookiePath(request))
          .maxAge(0)
          .secure(request.isSecure())
          .build());
    }
    this.cookiesToClear = cookieList;
  }

  /**
   * @param cookiesToClear - One or more Cookie objects that must have maxAge of 0
   */
  public CookieClearingLogoutHandler(ResponseCookie... cookiesToClear) {
    Assert.notNull(cookiesToClear, "List of cookies is required");
    List<Function<ServerHttpExchange, ResponseCookie>> cookieList = new ArrayList<>();
    for (ResponseCookie cookie : cookiesToClear) {
      Assert.isTrue(cookie.getMaxAge().isZero(), "Cookie maxAge must be 0");
      cookieList.add((request) -> cookie);
    }
    this.cookiesToClear = cookieList;
  }

  @Override
  public void logout(ServerHttpExchange request, @Nullable Authentication authentication) {
    this.cookiesToClear.forEach((f) -> request.addCookie(f.apply(request)));
  }

}
