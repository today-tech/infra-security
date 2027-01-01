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

package infra.security.rsocket.authentication;

import infra.core.Ordered;
import infra.util.Assert;

import infra.security.authentication.ReactiveAuthenticationManager;
import infra.security.core.Authentication;
import infra.security.core.context.ReactiveSecurityContextHolder;
import infra.security.rsocket.api.PayloadExchange;
import infra.security.rsocket.api.PayloadInterceptor;
import infra.security.rsocket.api.PayloadInterceptorChain;
import reactor.core.publisher.Mono;

/**
 * Uses the provided {@code ReactiveAuthenticationManager} to authenticate a Payload. If
 * authentication is successful, then the result is added to
 * {@link ReactiveSecurityContextHolder}.
 *
 * @author Rob Winch
 */
public class AuthenticationPayloadInterceptor implements PayloadInterceptor, Ordered {

  private final ReactiveAuthenticationManager authenticationManager;

  private int order;

  private PayloadExchangeAuthenticationConverter authenticationConverter = new BasicAuthenticationPayloadExchangeConverter();

  /**
   * Creates a new instance
   *
   * @param authenticationManager the manager to use. Cannot be null
   */
  public AuthenticationPayloadInterceptor(ReactiveAuthenticationManager authenticationManager) {
    Assert.notNull(authenticationManager, "authenticationManager is required");
    this.authenticationManager = authenticationManager;
  }

  @Override
  public int getOrder() {
    return this.order;
  }

  public void setOrder(int order) {
    this.order = order;
  }

  /**
   * Sets the convert to be used
   *
   * @param authenticationConverter the converter that extracts authentication from the payload
   */
  public void setAuthenticationConverter(PayloadExchangeAuthenticationConverter authenticationConverter) {
    Assert.notNull(authenticationConverter, "authenticationConverter is required");
    this.authenticationConverter = authenticationConverter;
  }

  @Override
  public Mono<Void> intercept(PayloadExchange exchange, PayloadInterceptorChain chain) {
    return this.authenticationConverter.convert(exchange)
            .switchIfEmpty(chain.next(exchange).then(Mono.empty()))
            .flatMap((a) -> this.authenticationManager.authenticate(a))
            .flatMap((a) -> onAuthenticationSuccess(chain.next(exchange), a));
  }

  private Mono<Void> onAuthenticationSuccess(Mono<Void> payload, Authentication authentication) {
    return payload.contextWrite(ReactiveSecurityContextHolder.withAuthentication(authentication));
  }

}
