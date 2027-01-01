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

package infra.security.web.context;

import java.util.Arrays;
import java.util.List;

import infra.util.Assert;
import infra.security.core.context.DeferredSecurityContext;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.web.ServerHttpExchange;

/**
 * @author Steve Riesenberg
 * @author Josh Cummings
 */
public final class DelegatingSecurityContextRepository implements SecurityContextRepository {

  private final List<SecurityContextRepository> delegates;

  public DelegatingSecurityContextRepository(SecurityContextRepository... delegates) {
    this(Arrays.asList(delegates));
  }

  public DelegatingSecurityContextRepository(List<SecurityContextRepository> delegates) {
    Assert.notEmpty(delegates, "delegates cannot be empty");
    this.delegates = delegates;
  }

  /**
   * @see SecurityContextRepository#loadContext
   * @deprecated Use {@link #loadDeferredContext(ServerHttpExchange)} instead.
   */
  @Override
  @Deprecated
  public SecurityContext loadContext(ServerHttpExchange context) {
    SecurityContext result = SecurityContextHolder.createEmptyContext();
    for (SecurityContextRepository delegate : this.delegates) {
      SecurityContext delegateResult = delegate.loadContext(context);
      if (result == null || delegate.containsContext(context)) {
        result = delegateResult;
      }
    }
    return result;
  }

  @Override
  public DeferredSecurityContext loadDeferredContext(ServerHttpExchange context) {
    DeferredSecurityContext deferredSecurityContext = null;
    for (SecurityContextRepository delegate : this.delegates) {
      if (deferredSecurityContext == null) {
        deferredSecurityContext = delegate.loadDeferredContext(context);
      }
      else {
        DeferredSecurityContext next = delegate.loadDeferredContext(context);
        deferredSecurityContext = new DelegatingDeferredSecurityContext(deferredSecurityContext, next);
      }
    }
    if (deferredSecurityContext == null) {
      throw new IllegalStateException("No deferredSecurityContext found");
    }
    return deferredSecurityContext;
  }

  @Override
  public void saveContext(SecurityContext context, ServerHttpExchange http) {
    for (SecurityContextRepository delegate : this.delegates) {
      delegate.saveContext(context, http);
    }
  }

  @Override
  public boolean containsContext(ServerHttpExchange context) {
    for (SecurityContextRepository delegate : this.delegates) {
      if (delegate.containsContext(context)) {
        return true;
      }
    }
    return false;
  }

  static final class DelegatingDeferredSecurityContext implements DeferredSecurityContext {

    private final DeferredSecurityContext previous;

    private final DeferredSecurityContext next;

    DelegatingDeferredSecurityContext(DeferredSecurityContext previous, DeferredSecurityContext next) {
      this.previous = previous;
      this.next = next;
    }

    @Override
    public SecurityContext get() {
      SecurityContext securityContext = this.previous.get();
      if (!this.previous.isGenerated()) {
        return securityContext;
      }
      return this.next.get();
    }

    @Override
    public boolean isGenerated() {
      return this.previous.isGenerated() && this.next.isGenerated();
    }

  }

}
