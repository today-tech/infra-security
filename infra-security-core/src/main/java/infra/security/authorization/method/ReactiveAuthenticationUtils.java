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

package infra.security.authorization.method;

import infra.security.authentication.AnonymousAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.authority.AuthorityUtils;
import infra.security.core.context.ReactiveSecurityContextHolder;
import infra.security.core.context.SecurityContext;

import reactor.core.publisher.Mono;

/**
 * For internal use only, as this contract is likely to change.
 *
 * @author Evgeniy Cheban
 */
final class ReactiveAuthenticationUtils {

  private static final Authentication ANONYMOUS = new AnonymousAuthenticationToken("key", "anonymous",
          AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));

  @SuppressWarnings("NullAway") // https://github.com/uber/NullAway/issues/1290
  static Mono<Authentication> getAuthentication() {
    return ReactiveSecurityContextHolder.getContext()
            .mapNotNull(SecurityContext::getAuthentication)
            .defaultIfEmpty(ANONYMOUS);
  }

  private ReactiveAuthenticationUtils() {
  }

}
