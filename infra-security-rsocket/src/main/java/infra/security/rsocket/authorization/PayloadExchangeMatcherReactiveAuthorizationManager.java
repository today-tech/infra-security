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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.rsocket.authorization;

import infra.util.Assert;

import java.util.ArrayList;
import java.util.List;

import infra.security.authorization.AuthorizationDecision;
import infra.security.authorization.AuthorizationResult;
import infra.security.authorization.ReactiveAuthorizationManager;
import infra.security.core.Authentication;
import infra.security.rsocket.api.PayloadExchange;
import infra.security.rsocket.util.matcher.PayloadExchangeAuthorizationContext;
import infra.security.rsocket.util.matcher.PayloadExchangeMatcher;
import infra.security.rsocket.util.matcher.PayloadExchangeMatcher.MatchResult;
import infra.security.rsocket.util.matcher.PayloadExchangeMatcherEntry;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * Maps {@link PayloadExchangeMatcher} instances to {@link ReactiveAuthorizationManager} instances.
 *
 * @author Rob Winch
 */
public final class PayloadExchangeMatcherReactiveAuthorizationManager
        implements ReactiveAuthorizationManager<PayloadExchange> {

  private final List<PayloadExchangeMatcherEntry<ReactiveAuthorizationManager<PayloadExchangeAuthorizationContext>>> mappings;

  private PayloadExchangeMatcherReactiveAuthorizationManager(
          List<PayloadExchangeMatcherEntry<ReactiveAuthorizationManager<PayloadExchangeAuthorizationContext>>> mappings) {
    Assert.notEmpty(mappings, "mappings is required");
    this.mappings = mappings;
  }

  @Override
  @SuppressWarnings("NullAway") // https://github.com/uber/NullAway/issues/1290
  public Mono<AuthorizationResult> authorize(Mono<Authentication> authentication, PayloadExchange exchange) {
    return Flux.fromIterable(this.mappings)
            .concatMap((mapping) -> mapping.getMatcher()
                    .matches(exchange)
                    .filter(PayloadExchangeMatcher.MatchResult::isMatch)
                    .mapNotNull(MatchResult::getVariables)
                    .flatMap((variables) -> mapping.getEntry()
                            .authorize(authentication, new PayloadExchangeAuthorizationContext(exchange, variables))))
            .next()
            .switchIfEmpty(Mono.fromCallable(() -> new AuthorizationDecision(false)));
  }

  public static PayloadExchangeMatcherReactiveAuthorizationManager.Builder builder() {
    return new PayloadExchangeMatcherReactiveAuthorizationManager.Builder();
  }

  public static final class Builder {

    private final List<PayloadExchangeMatcherEntry<ReactiveAuthorizationManager<PayloadExchangeAuthorizationContext>>> mappings = new ArrayList<>();

    private Builder() {
    }

    public PayloadExchangeMatcherReactiveAuthorizationManager.Builder add(
            PayloadExchangeMatcherEntry<ReactiveAuthorizationManager<PayloadExchangeAuthorizationContext>> entry) {
      this.mappings.add(entry);
      return this;
    }

    public PayloadExchangeMatcherReactiveAuthorizationManager build() {
      return new PayloadExchangeMatcherReactiveAuthorizationManager(this.mappings);
    }

  }

}
