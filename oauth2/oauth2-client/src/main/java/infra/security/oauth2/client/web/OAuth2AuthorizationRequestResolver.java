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
 * Implementations of this interface are capable of resolving an
 * {@link OAuth2AuthorizationRequest} from the provided {@code ServerHttpExchange}. Used
 * by the {@link OAuth2AuthorizationRequestRedirectFilter} for resolving Authorization
 * Requests.
 *
 * @author Joe Grandja
 * @author Rob Winch
 * @see OAuth2AuthorizationRequest
 * @see OAuth2AuthorizationRequestRedirectFilter
 */
public interface OAuth2AuthorizationRequestResolver {

  /**
   * Returns the {@link OAuth2AuthorizationRequest} resolved from the provided
   * {@code ServerHttpExchange} or {@code null} if not available.
   *
   * @param request the {@code ServerHttpExchange}
   * @return the resolved {@link OAuth2AuthorizationRequest} or {@code null} if not
   * available
   */
  @Nullable OAuth2AuthorizationRequest resolve(ServerHttpExchange request);

  /**
   * Returns the {@link OAuth2AuthorizationRequest} resolved from the provided
   * {@code ServerHttpExchange} or {@code null} if not available.
   *
   * @param request the {@code ServerHttpExchange}
   * @param clientRegistrationId the clientRegistrationId to use
   * @return the resolved {@link OAuth2AuthorizationRequest} or {@code null} if not
   * available
   */
  @Nullable OAuth2AuthorizationRequest resolve(ServerHttpExchange request, String clientRegistrationId);

}
