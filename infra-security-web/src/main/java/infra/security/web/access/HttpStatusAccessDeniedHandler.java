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

package infra.security.web.access;

import java.io.IOException;

import infra.http.HttpStatus;
import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.access.AccessDeniedException;
import infra.web.ServerHttpExchange;

/**
 * An {@link AccessDeniedHandler} that sends an {@link HttpStatus} as a response.
 *
 * @author Sangyoon Jeong
 */
public final class HttpStatusAccessDeniedHandler implements AccessDeniedHandler {

  private static final Logger logger = LoggerFactory.getLogger(HttpStatusAccessDeniedHandler.class);

  private final HttpStatus httpStatus;

  /**
   * Creates a new instance.
   *
   * @param httpStatus the HttpStatus to set
   */
  public HttpStatusAccessDeniedHandler(HttpStatus httpStatus) {
    Assert.notNull(httpStatus, "httpStatus is required");
    this.httpStatus = httpStatus;
  }

  @Override
  public void handle(ServerHttpExchange request, AccessDeniedException accessDeniedException) throws IOException {
    logger.debug("Access denied with status code {}", httpStatus);
    request.sendError(httpStatus, "Access Denied");
  }

}
