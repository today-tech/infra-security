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

package infra.security.web;

import java.io.IOException;

import infra.http.HttpHeaders;
import infra.http.HttpStatus;
import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.web.util.UrlUtils;
import infra.web.ServerHttpExchange;

/**
 * Simple implementation of <tt>RedirectStrategy</tt> which is the default used throughout
 * the framework.
 *
 * @author Luke Taylor
 * @author Mark Chesney
 */
public class DefaultRedirectStrategy implements RedirectStrategy {

  protected final Logger logger = LoggerFactory.getLogger(getClass());

  private boolean contextRelative;

  private HttpStatus statusCode = HttpStatus.FOUND;

  /**
   * Redirects the response to the supplied URL.
   * <p>
   * If <tt>contextRelative</tt> is set, the redirect value will be the value after the
   * request context path. Note that this will result in the loss of protocol
   * information (HTTP or HTTPS), so will cause problems if a redirect is being
   * performed to change to HTTPS, for example.
   */
  @Override
  public void sendRedirect(ServerHttpExchange http, String url) throws IOException {
    String redirectUrl = calculateRedirectUrl(url);
    if (this.logger.isDebugEnabled()) {
      this.logger.debug("Redirecting to {}", redirectUrl);
    }
    if (this.statusCode == HttpStatus.FOUND) {
      http.sendRedirect(redirectUrl);
    }
    else {
      http.setHeader(HttpHeaders.LOCATION, redirectUrl);
      http.setStatus(this.statusCode.value());
      http.flush();
    }
  }

  protected String calculateRedirectUrl(String url) {
    if (!UrlUtils.isAbsoluteUrl(url)) {
      if (isContextRelative()) {
        return url;
      }
      return url;
    }
    // Full URL, including http(s)://
    if (!isContextRelative()) {
      return url;
    }
    // Calculate the relative URL from the fully qualified URL, minus the last
    // occurrence of the scheme and base context.
    url = url.substring(url.lastIndexOf("://") + 3);
    if (url.length() > 1 && url.charAt(0) == '/') {
      url = url.substring(1);
    }
    return url;
  }

  /**
   * If <tt>true</tt>, causes any redirection URLs to be calculated minus the protocol
   * (defaults to <tt>false</tt>).
   */
  public void setContextRelative(boolean useRelativeContext) {
    this.contextRelative = useRelativeContext;
  }

  /**
   * Returns <tt>true</tt>, if the redirection URL should be calculated minus the
   * protocol (defaults to <tt>false</tt>).
   */
  protected boolean isContextRelative() {
    return this.contextRelative;
  }

  /**
   * Sets the HTTP status code to use. The default is {@link HttpStatus#FOUND}.
   * <p>
   * Note that according to RFC 7231, with {@link HttpStatus#FOUND}, a user agent MAY
   * change the request method from POST to GET for the subsequent request. If this
   * behavior is undesired, {@link HttpStatus#TEMPORARY_REDIRECT} can be used instead.
   *
   * @param statusCode the HTTP status code to use.
   */
  public void setStatusCode(HttpStatus statusCode) {
    Assert.notNull(statusCode, "statusCode is required");
    this.statusCode = statusCode;
  }

}
