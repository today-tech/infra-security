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

package infra.security.oauth2.server.resource.authentication;

import infra.core.conversion.Converter;
import infra.util.Assert;

import infra.security.authentication.AbstractAuthenticationToken;
import infra.security.oauth2.jwt.Jwt;
import reactor.core.publisher.Mono;

/**
 * A reactive {@link Converter} for adapting a non-blocking imperative {@link Converter}
 *
 * @author Josh Cummings
 */
public class ReactiveJwtAuthenticationConverterAdapter implements Converter<Jwt, Mono<AbstractAuthenticationToken>> {

  private final Converter<Jwt, AbstractAuthenticationToken> delegate;

  public ReactiveJwtAuthenticationConverterAdapter(Converter<Jwt, AbstractAuthenticationToken> delegate) {
    Assert.notNull(delegate, "delegate is required");
    this.delegate = delegate;
  }

  @Override
  public final Mono<AbstractAuthenticationToken> convert(Jwt jwt) {
    return Mono.just(jwt).map(this.delegate::convert);
  }

}
