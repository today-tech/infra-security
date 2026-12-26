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

package infra.security.web.context;

import org.jspecify.annotations.Nullable;

import java.util.function.Supplier;

import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.core.context.DeferredSecurityContext;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolderStrategy;

/**
 * @author Steve Riesenberg
 */
final class SupplierDeferredSecurityContext implements DeferredSecurityContext {

  private static final Logger logger = LoggerFactory.getLogger(SupplierDeferredSecurityContext.class);

  private final Supplier<@Nullable SecurityContext> supplier;

  private final SecurityContextHolderStrategy strategy;

  private @Nullable SecurityContext securityContext;

  private boolean missingContext;

  SupplierDeferredSecurityContext(Supplier<@Nullable SecurityContext> supplier, SecurityContextHolderStrategy strategy) {
    this.supplier = supplier;
    this.strategy = strategy;
  }

  @Override
  public @Nullable SecurityContext get() {
    init();
    return this.securityContext;
  }

  @Override
  public boolean isGenerated() {
    init();
    return this.missingContext;
  }

  private void init() {
    if (this.securityContext != null) {
      return;
    }

    this.securityContext = this.supplier.get();
    this.missingContext = (this.securityContext == null);
    if (this.missingContext) {
      this.securityContext = this.strategy.createEmptyContext();
      if (logger.isTraceEnabled()) {
        logger.trace("Created {}", this.securityContext);
      }
    }
  }

}
