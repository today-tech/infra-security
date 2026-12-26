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

import org.jspecify.annotations.Nullable;

import infra.http.HttpStatus;
import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.access.AccessDeniedException;
import infra.security.web.WebAttributes;
import infra.web.ServerHttpExchange;

/**
 * Base implementation of {@link AccessDeniedHandler}.
 * <p>
 * This implementation sends a 403 (SC_FORBIDDEN) HTTP error code. In addition, if an
 * {@link #errorPage} is defined, the implementation will perform a request dispatcher
 * "forward" to the specified error page view. Being a "forward", the
 * <code>SecurityContextHolder</code> will remain populated. This is of benefit if the
 * view (or a tag library or macro) wishes to access the
 * <code>SecurityContextHolder</code>. The request scope will also be populated with the
 * exception itself, available from the key {@link WebAttributes#ACCESS_DENIED_403}.
 *
 * @author Ben Alex
 */
public class AccessDeniedHandlerImpl implements AccessDeniedHandler {

  protected static final Logger logger = LoggerFactory.getLogger(AccessDeniedHandlerImpl.class);

  private @Nullable String errorPage;

  @Override
  public void handle(ServerHttpExchange request, AccessDeniedException accessDeniedException) throws Exception {
    if (request.isCommitted()) {
      logger.trace("Did not write to response since already committed");
      return;
    }
    if (this.errorPage == null) {
      logger.debug("Responding with 403 status code");
      request.sendError(HttpStatus.FORBIDDEN.value(), HttpStatus.FORBIDDEN.getReasonPhrase());
      return;
    }
    // Put exception into request scope (perhaps of use to a view)
    request.setAttribute(WebAttributes.ACCESS_DENIED_403, accessDeniedException);
    // Set the 403 status code.
    request.setStatus(HttpStatus.FORBIDDEN.value());
    // forward to error page.
    if (logger.isDebugEnabled()) {
      logger.debug("Forwarding to {} with status code 403", this.errorPage);
    }
    request.forward(errorPage);
  }

  /**
   * The error page to use. Must begin with a "/" and is interpreted relative to the
   * current context root.
   *
   * @param errorPage the dispatcher path to display
   * @throws IllegalArgumentException if the argument doesn't comply with the above
   * limitations
   */
  public void setErrorPage(String errorPage) {
    Assert.isTrue(errorPage == null || errorPage.startsWith("/"), "errorPage must begin with '/'");
    this.errorPage = errorPage;
  }

}
