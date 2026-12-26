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

package infra.security.authentication;

import infra.logging.Logger;
import infra.logging.LoggerFactory;

import java.util.Arrays;
import java.util.List;
import java.util.function.Function;

import infra.util.Assert;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * A {@link ReactiveAuthenticationManager} that delegates to other
 * {@link ReactiveAuthenticationManager} instances. When {@code continueOnError} is
 * {@code true}, will continue until the first non-empty, non-error result; otherwise,
 * will continue only until the first non-empty result.
 *
 * @author Rob Winch
 */
public class DelegatingReactiveAuthenticationManager implements ReactiveAuthenticationManager {

  private final List<ReactiveAuthenticationManager> delegates;

  private boolean continueOnError = false;

  private final Logger logger = LoggerFactory.getLogger(getClass());

  public DelegatingReactiveAuthenticationManager(ReactiveAuthenticationManager... entryPoints) {
    this(Arrays.asList(entryPoints));
  }

  public DelegatingReactiveAuthenticationManager(List<ReactiveAuthenticationManager> entryPoints) {
    Assert.notEmpty(entryPoints, "entryPoints is required");
    this.delegates = entryPoints;
  }

  @Override
  public Mono<Authentication> authenticate(Authentication authentication) {
    Flux<ReactiveAuthenticationManager> result = Flux.fromIterable(this.delegates);
    Function<ReactiveAuthenticationManager, Mono<Authentication>> logging = (m) -> m.authenticate(authentication)
            .doOnError(AuthenticationException.class, (ex) -> ex.setAuthenticationRequest(authentication))
            .doOnError(this.logger::debug);
    return ((this.continueOnError) ? result.concatMapDelayError(logging) : result.concatMap(logging)).next();
  }

  /**
   * Continue iterating when a delegate errors, defaults to {@code false}
   *
   * @param continueOnError whether to continue when a delegate errors
   */
  public void setContinueOnError(boolean continueOnError) {
    this.continueOnError = continueOnError;
  }

}
