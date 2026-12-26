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

package infra.security.web.savedrequest;

import org.jspecify.annotations.Nullable;

import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.web.util.UrlUtils;
import infra.security.web.util.matcher.AnyRequestMatcher;
import infra.security.web.util.matcher.RequestMatcher;
import infra.session.Session;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;
import infra.web.util.UriComponentsBuilder;

/**
 * {@code RequestCache} which stores the {@code SavedRequest} in the Session.
 * <p>
 * The {@link DefaultSavedRequest} class is used as the implementation.
 *
 * @author Luke Taylor
 * @author Eddú Meléndez
 */
public class HttpSessionRequestCache implements RequestCache {

  static final String SAVED_REQUEST = "INFRA_SECURITY_SAVED_REQUEST";

  protected final Logger logger = LoggerFactory.getLogger(this.getClass());

  private boolean createSessionAllowed = true;

  private RequestMatcher requestMatcher = AnyRequestMatcher.INSTANCE;

  private String sessionAttrName = SAVED_REQUEST;

  private String matchingRequestParameterName = "continue";

  /**
   * Stores the current request, provided the configuration properties allow it.
   */
  @Override
  public void saveRequest(ServerHttpExchange request) {
    if (!this.requestMatcher.matches(request)) {
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Did not save request since it did not match [{}]", this.requestMatcher);
      }
      return;
    }

    if (this.createSessionAllowed || request.getSession(false) != null) {
      // Store the HTTP request itself. Used by
      // AbstractAuthenticationProcessingFilter
      // for redirection after successful authentication (SEC-29)
      DefaultSavedRequest savedRequest = new DefaultSavedRequest(request, this.matchingRequestParameterName);
      request.getSession().setAttribute(this.sessionAttrName, savedRequest);
      if (this.logger.isDebugEnabled()) {
        this.logger.debug("Saved request {} to session", savedRequest.getRedirectUrl());
      }
    }
    else {
      this.logger.trace("Did not save request since there's no session and createSessionAllowed is false");
    }
  }

  @Override
  public @Nullable SavedRequest getRequest(ServerHttpExchange currentRequest) {
    Session session = currentRequest.getSession(false);
    return (session != null) ? (SavedRequest) session.getAttribute(this.sessionAttrName) : null;
  }

  @Override
  public void removeRequest(ServerHttpExchange currentRequest) {
    Session session = currentRequest.getSession(false);
    if (session != null) {
      this.logger.trace("Removing DefaultSavedRequest from session if present");
      session.removeAttribute(this.sessionAttrName);
    }
  }

  @Override
  public @Nullable ServerHttpExchange getMatchingRequest(ServerHttpExchange request) {
    if (this.matchingRequestParameterName != null) {
      if (!StringUtils.hasText(request.getQueryString()) || !UriComponentsBuilder.create()
              .query(request.getQueryString())
              .build()
              .getQueryParams()
              .containsKey(this.matchingRequestParameterName)) {
        this.logger.trace(
                "matchingRequestParameterName is required for getMatchingRequest to lookup a value, but not provided");
        return null;
      }
    }
    SavedRequest saved = getRequest(request);
    if (saved == null) {
      this.logger.trace("No saved request");
      return null;
    }
    if (!matchesSavedRequest(request, saved)) {
      if (this.logger.isTraceEnabled()) {
        this.logger.trace("Did not match request {} to the saved one {}", UrlUtils.buildRequestUrl(request), saved);
      }
      return null;
    }
    removeRequest(request);
    if (this.logger.isDebugEnabled()) {
      this.logger.debug("Loaded matching saved request {}", saved.getRedirectUrl());
    }
    return new SavedRequestAwareWrapper(saved, request);
  }

  private boolean matchesSavedRequest(ServerHttpExchange request, SavedRequest savedRequest) {
    String currentUrl = UrlUtils.buildFullRequestUrl(request);
    return savedRequest.getRedirectUrl().equals(currentUrl);
  }

  /**
   * Allows selective use of saved requests for a subset of requests. By default any
   * request will be cached by the {@code saveRequest} method.
   * <p>
   * If set, only matching requests will be cached.
   *
   * @param requestMatcher a request matching strategy which defines which requests
   * should be cached.
   */
  public void setRequestMatcher(RequestMatcher requestMatcher) {
    this.requestMatcher = requestMatcher;
  }

  /**
   * If <code>true</code>, indicates that it is permitted to store the target URL and
   * exception information in a new <code>Session</code> (the default). In
   * situations where you do not wish to unnecessarily create <code>Session</code>s
   * - because the user agent will know the failed URL, such as with BASIC or Digest
   * authentication - you may wish to set this property to <code>false</code>.
   */
  public void setCreateSessionAllowed(boolean createSessionAllowed) {
    this.createSessionAllowed = createSessionAllowed;
  }

  /**
   * If the {@code sessionAttrName} property is set, the request is stored in the
   * session using this attribute name. Default is "INFRA_SECURITY_SAVED_REQUEST".
   *
   * @param sessionAttrName a new session attribute name.
   */
  public void setSessionAttrName(String sessionAttrName) {
    this.sessionAttrName = sessionAttrName;
  }

  /**
   * Specify the name of a query parameter that is added to the URL that specifies the
   * request cache should be checked in
   * {@link #getMatchingRequest(ServerHttpExchange)}
   *
   * @param matchingRequestParameterName the parameter name that must be in the request
   * for {@link #getMatchingRequest(ServerHttpExchange)} to check
   * the session. Default is "continue".
   */
  public void setMatchingRequestParameterName(String matchingRequestParameterName) {
    this.matchingRequestParameterName = matchingRequestParameterName;
  }

}
