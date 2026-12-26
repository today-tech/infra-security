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

package infra.security.web.authentication;

import org.jspecify.annotations.Nullable;

import java.util.List;

import infra.util.Assert;
import infra.security.core.Authentication;
import infra.web.ServerHttpExchange;

/**
 * A {@link AuthenticationConverter}, that iterates over multiple
 * {@link AuthenticationConverter}. The first non-null {@link Authentication} will be used
 * as a result.
 *
 * @author Max Batischev
 */
public final class DelegatingAuthenticationConverter implements AuthenticationConverter {

  private final List<AuthenticationConverter> delegates;

  public DelegatingAuthenticationConverter(List<AuthenticationConverter> delegates) {
    Assert.notEmpty(delegates, "delegates is required");
    this.delegates = List.copyOf(delegates);
  }

  public DelegatingAuthenticationConverter(AuthenticationConverter... delegates) {
    Assert.notEmpty(delegates, "delegates is required");
    this.delegates = List.of(delegates);
  }

  @Override
  public @Nullable Authentication convert(ServerHttpExchange request) {
    for (AuthenticationConverter delegate : this.delegates) {
      Authentication authentication = delegate.convert(request);
      if (authentication != null) {
        return authentication;
      }
    }
    return null;
  }

}
