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

import java.io.IOException;

import infra.http.HttpStatus;
import infra.util.Assert;
import infra.security.core.Authentication;
import infra.web.ServerHttpExchange;

/**
 * Implementation of the {@link LogoutSuccessHandler}. By default returns an HTTP status
 * code of {@code 200}. This is useful in REST-type scenarios where a redirect upon a
 * successful logout is not desired.
 *
 * @author Gunnar Hillert
 */
public class HttpStatusReturningLogoutSuccessHandler implements LogoutSuccessHandler {

  private final HttpStatus httpStatusToReturn;

  /**
   * Initialize the {@code HttpStatusLogoutSuccessHandler} with a user-defined
   * {@link HttpStatus}.
   *
   * @param httpStatusToReturn Must not be {@code null}.
   */
  public HttpStatusReturningLogoutSuccessHandler(HttpStatus httpStatusToReturn) {
    Assert.notNull(httpStatusToReturn, "The provided HttpStatus is required");
    this.httpStatusToReturn = httpStatusToReturn;
  }

  /**
   * Initialize the {@code HttpStatusLogoutSuccessHandler} with the default
   * {@link HttpStatus#OK}.
   */
  public HttpStatusReturningLogoutSuccessHandler() {
    this.httpStatusToReturn = HttpStatus.OK;
  }

  /**
   * Implementation of
   * {@link LogoutSuccessHandler#onLogoutSuccess(ServerHttpExchange, Authentication)}
   */
  @Override
  public void onLogoutSuccess(ServerHttpExchange request, @Nullable Authentication authentication) throws IOException {
    request.setStatus(this.httpStatusToReturn.value());
    request.getWriter().flush();
  }

}
