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

import infra.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import infra.web.ServerHttpExchange;

/**
 * Implementations of this interface are responsible for the persistence of
 * {@link OAuth2AuthorizationRequest} between requests.
 *
 * <p>
 * Used by the {@link OAuth2AuthorizationRequestRedirectFilter} for persisting the
 * Authorization Request before it initiates the authorization code grant flow. As well,
 * used by the {@link OAuth2LoginAuthenticationFilter} for resolving the associated
 * Authorization Request when handling the callback of the Authorization Response.
 *
 * @param <T> The type of OAuth 2.0 Authorization Request
 * @author Joe Grandja
 * @see OAuth2AuthorizationRequest
 * @see HttpSessionOAuth2AuthorizationRequestRepository
 */
public interface AuthorizationRequestRepository<T extends OAuth2AuthorizationRequest> {

  /**
   * Returns the {@link OAuth2AuthorizationRequest} associated to the provided
   * {@code ServerHttpExchange} or {@code null} if not available.
   *
   * @param request the {@code ServerHttpExchange}
   * @return the {@link OAuth2AuthorizationRequest} or {@code null} if not available
   */
  @Nullable T loadAuthorizationRequest(ServerHttpExchange request);

  /**
   * Persists the {@link OAuth2AuthorizationRequest} associating it to the provided
   * {@code ServerHttpExchange}.
   *
   * @param authorizationRequest the {@link OAuth2AuthorizationRequest}
   * @param request the {@code ServerHttpExchange}
   */
  void saveAuthorizationRequest(T authorizationRequest, ServerHttpExchange request);

  /**
   * Removes and returns the {@link OAuth2AuthorizationRequest} associated to the
   * provided {@code ServerHttpExchange}
   *
   * @param request the {@code ServerHttpExchange}
   * @return the {@link OAuth2AuthorizationRequest} or {@code null} if not available
   */
  @Nullable T removeAuthorizationRequest(ServerHttpExchange request);

}
