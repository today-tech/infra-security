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

package infra.security.docs.web.filterdelegation;

import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;

/**
 * Illustrates delegation to an existing filter in the same chain.
 */
final class DelegatingFilter implements Filter {

  // tag::dofilter[]
  private final Filter delegate;

  DelegatingFilter(Filter delegate) {
    this.delegate = delegate;
  }

  @Override
  public void doFilter(ServerHttpExchange exchange, FilterChain chain) throws Exception {
    this.delegate.doFilter(exchange, chain);
  }
  // end::dofilter[]

}
