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

package infra.security.authentication.ott.reactive;

import java.util.function.Function;

import infra.util.Assert;
import infra.security.authentication.ReactiveAuthenticationManager;
import infra.security.authentication.ott.InvalidOneTimeTokenException;
import infra.security.authentication.ott.OneTimeTokenAuthentication;
import infra.security.authentication.ott.OneTimeTokenAuthenticationToken;
import infra.security.core.Authentication;
import infra.security.core.userdetails.ReactiveUserDetailsService;
import infra.security.core.userdetails.UserDetails;
import reactor.core.publisher.Mono;

/**
 * A {@link ReactiveAuthenticationManager} for one time tokens.
 *
 * @author Max Batischev
 */
public final class OneTimeTokenReactiveAuthenticationManager implements ReactiveAuthenticationManager {

  private final ReactiveOneTimeTokenService oneTimeTokenService;

  private final ReactiveUserDetailsService userDetailsService;

  public OneTimeTokenReactiveAuthenticationManager(ReactiveOneTimeTokenService oneTimeTokenService,
          ReactiveUserDetailsService userDetailsService) {
    Assert.notNull(oneTimeTokenService, "oneTimeTokenService is required");
    Assert.notNull(userDetailsService, "userDetailsService is required");
    this.oneTimeTokenService = oneTimeTokenService;
    this.userDetailsService = userDetailsService;
  }

  @Override
  public Mono<Authentication> authenticate(Authentication authentication) {
    if (!(authentication instanceof OneTimeTokenAuthenticationToken otpAuthenticationToken)) {
      return Mono.empty();
    }
    return this.oneTimeTokenService.consume(otpAuthenticationToken)
            .switchIfEmpty(Mono.defer(() -> Mono.error(new InvalidOneTimeTokenException("Invalid token"))))
            .flatMap((consumed) -> this.userDetailsService.findByUsername(consumed.getUsername()))
            .map(onSuccess(otpAuthenticationToken));
  }

  private Function<UserDetails, OneTimeTokenAuthentication> onSuccess(OneTimeTokenAuthenticationToken token) {
    return (user) -> {
      OneTimeTokenAuthentication authenticated = new OneTimeTokenAuthentication(user, user.getAuthorities());
      authenticated.setDetails(token.getDetails());
      return authenticated;
    };
  }

}
