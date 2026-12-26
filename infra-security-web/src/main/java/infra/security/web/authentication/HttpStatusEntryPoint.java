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

package infra.security.web.authentication;

import infra.http.HttpStatus;
import infra.util.Assert;
import infra.security.core.AuthenticationException;
import infra.security.web.AuthenticationEntryPoint;
import infra.web.ServerHttpExchange;

/**
 * An {@link AuthenticationEntryPoint} that sends a generic {@link HttpStatus} as a
 * response. Useful for JavaScript clients which cannot use Basic authentication since the
 * browser intercepts the response.
 *
 * @author Rob Winch
 */
public final class HttpStatusEntryPoint implements AuthenticationEntryPoint {

  private final HttpStatus httpStatus;

  /**
   * Creates a new instance.
   *
   * @param httpStatus the HttpStatus to set
   */
  public HttpStatusEntryPoint(HttpStatus httpStatus) {
    Assert.notNull(httpStatus, "httpStatus is required");
    this.httpStatus = httpStatus;
  }

  @Override
  public void commence(ServerHttpExchange context, AuthenticationException authException) {
    context.setStatus(this.httpStatus.value());
  }

}
