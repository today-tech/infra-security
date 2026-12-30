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

package infra.security.oauth2.client;

import java.util.Map;

import infra.security.core.Authentication;
import infra.security.oauth2.core.OAuth2AuthorizationException;

/**
 * Handles when an OAuth 2.0 Client fails to authorize (or re-authorize) via the
 * Authorization Server or Resource Server.
 *
 * @author Joe Grandja
 * @see OAuth2AuthorizedClient
 * @see OAuth2AuthorizedClientManager
 */
@FunctionalInterface
public interface OAuth2AuthorizationFailureHandler {

  /**
   * Called when an OAuth 2.0 Client fails to authorize (or re-authorize) via the
   * Authorization Server or Resource Server.
   *
   * @param authorizationException the exception that contains details about what failed
   * @param principal the {@code Principal} associated with the attempted authorization
   * @param attributes an immutable map of optional attributes, such as the current
   * {@code infra.web.ServerHttpExchange} for a web request
   */
  void onAuthorizationFailure(OAuth2AuthorizationException authorizationException, Authentication principal,
          Map<String, Object> attributes);

}
