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

package infra.security.oauth2.client.web;

import org.jspecify.annotations.Nullable;

import infra.util.Assert;
import infra.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import infra.security.oauth2.core.endpoint.OAuth2ParameterNames;
import infra.session.Session;
import infra.web.ServerHttpExchange;

/**
 * An implementation of an {@link AuthorizationRequestRepository} that stores
 * {@link OAuth2AuthorizationRequest} in the {@code Session}.
 *
 * @author Joe Grandja
 * @author Rob Winch
 * @author Craig Andrews
 * @see AuthorizationRequestRepository
 * @see OAuth2AuthorizationRequest
 */
public final class HttpSessionOAuth2AuthorizationRequestRepository implements AuthorizationRequestRepository<OAuth2AuthorizationRequest> {

  private static final String DEFAULT_AUTHORIZATION_REQUEST_ATTR_NAME = HttpSessionOAuth2AuthorizationRequestRepository.class
          .getName() + ".AUTHORIZATION_REQUEST";

  private final String sessionAttributeName = DEFAULT_AUTHORIZATION_REQUEST_ATTR_NAME;

  @Override
  public @Nullable OAuth2AuthorizationRequest loadAuthorizationRequest(ServerHttpExchange request) {
    Assert.notNull(request, "request is required");
    String stateParameter = getStateParameter(request);
    if (stateParameter == null) {
      return null;
    }
    OAuth2AuthorizationRequest authorizationRequest = getAuthorizationRequest(request);
    return (authorizationRequest != null && stateParameter.equals(authorizationRequest.getState()))
            ? authorizationRequest : null;
  }

  @Override
  public void saveAuthorizationRequest(OAuth2AuthorizationRequest authorizationRequest, ServerHttpExchange request) {
    Assert.notNull(request, "request is required");
    if (authorizationRequest == null) {
      removeAuthorizationRequest(request);
      return;
    }
    String state = authorizationRequest.getState();
    Assert.hasText(state, "authorizationRequest.state cannot be empty");
    request.getSession().setAttribute(this.sessionAttributeName, authorizationRequest);
  }

  @Override
  public @Nullable OAuth2AuthorizationRequest removeAuthorizationRequest(ServerHttpExchange request) {
    OAuth2AuthorizationRequest authorizationRequest = loadAuthorizationRequest(request);
    if (authorizationRequest != null) {
      request.getSession().removeAttribute(this.sessionAttributeName);
    }
    return authorizationRequest;
  }

  /**
   * Gets the state parameter from the {@link ServerHttpExchange}
   *
   * @param request the request to use
   * @return the state parameter or null if not found
   */
  private @Nullable String getStateParameter(ServerHttpExchange request) {
    return request.getParameter(OAuth2ParameterNames.STATE);
  }

  private @Nullable OAuth2AuthorizationRequest getAuthorizationRequest(ServerHttpExchange request) {
    Session session = request.getSession(false);
    return (session != null) ? (OAuth2AuthorizationRequest) session.getAttribute(this.sessionAttributeName) : null;
  }

}
