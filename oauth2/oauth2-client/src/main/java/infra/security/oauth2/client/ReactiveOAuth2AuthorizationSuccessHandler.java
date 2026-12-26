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
import reactor.core.publisher.Mono;

/**
 * Handles when an OAuth 2.0 Client has been successfully authorized (or re-authorized)
 * via the authorization server.
 *
 * @author Phil Clay
 */
@FunctionalInterface
public interface ReactiveOAuth2AuthorizationSuccessHandler {

  /**
   * Called when an OAuth 2.0 Client has been successfully authorized (or re-authorized)
   * via the authorization server.
   *
   * @param authorizedClient the client that was successfully authorized
   * @param principal the {@code Principal} associated with the authorized client
   * @param attributes an immutable {@code Map} of extra optional attributes present
   * under certain conditions.
   * @return an empty {@link Mono} that completes after this handler has finished
   * handling the event.
   */
  Mono<Void> onAuthorizationSuccess(OAuth2AuthorizedClient authorizedClient, Authentication principal, Map<String, Object> attributes);

}
