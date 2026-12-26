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

package infra.security.web.firewall;

import java.io.IOException;

import infra.http.HttpStatus;
import infra.http.HttpStatusCode;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.web.ServerHttpExchange;

/**
 * A simple implementation of {@link RequestRejectedHandler} that sends an error with
 * configurable status code.
 *
 * @author Leonard Brünings
 */
public class HttpStatusRequestRejectedHandler implements RequestRejectedHandler {

  private static final Logger logger = LoggerFactory.getLogger(HttpStatusRequestRejectedHandler.class);

  private final HttpStatusCode httpError;

  /**
   * Constructs an instance which uses {@code 400} as response code.
   */
  public HttpStatusRequestRejectedHandler() {
    this.httpError = HttpStatus.BAD_REQUEST;
  }

  /**
   * Constructs an instance which uses a configurable http code as response.
   *
   * @param httpError http status code to use
   */
  public HttpStatusRequestRejectedHandler(HttpStatusCode httpError) {
    this.httpError = httpError;
  }

  @Override
  public void handle(ServerHttpExchange request, RequestRejectedException requestRejectedException) throws IOException {
    logger.debug("Rejecting request due to: {}", requestRejectedException.getMessage(), requestRejectedException);
    request.sendError(httpError);
  }

}
