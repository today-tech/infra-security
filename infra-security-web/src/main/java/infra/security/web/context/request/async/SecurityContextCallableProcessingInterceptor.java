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

package infra.security.web.context.request.async;

import org.jspecify.annotations.Nullable;

import java.util.concurrent.Callable;

import infra.util.Assert;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.web.ServerHttpExchange;
import infra.web.async.CallableProcessingInterceptor;

/**
 * <p>
 * Allows for integration with Web MVC's {@link Callable} support.
 * </p>
 * <p>
 * A {@link CallableProcessingInterceptor} that establishes the injected
 * {@link SecurityContext} on the {@link SecurityContextHolder} when
 * {@link #preProcess(infra.web.ServerHttpExchange, Callable)} is invoked. It also clear out the
 * {@link SecurityContextHolder} by invoking {@link SecurityContextHolder#clearContext()}
 * in the {@link #postProcess(infra.web.ServerHttpExchange, Callable, Object)} method.
 * </p>
 *
 * @author Rob Winch
 */
public final class SecurityContextCallableProcessingInterceptor implements CallableProcessingInterceptor {

  private volatile @Nullable SecurityContext securityContext;

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

  /**
   * Create a new {@link SecurityContextCallableProcessingInterceptor} that uses the
   * {@link SecurityContext} from the {@link SecurityContextHolder} at the time
   * {@link #beforeConcurrentHandling(infra.web.ServerHttpExchange, Callable)} is invoked.
   */
  public SecurityContextCallableProcessingInterceptor() {
  }

  /**
   * Creates a new {@link SecurityContextCallableProcessingInterceptor} with the
   * specified {@link SecurityContext}.
   *
   * @param securityContext the {@link SecurityContext} to set on the
   * {@link SecurityContextHolder} in {@link #preProcess(ServerHttpExchange, Callable)}.
   * Cannot be null.
   * @throws IllegalArgumentException if {@link SecurityContext} is null.
   */
  public SecurityContextCallableProcessingInterceptor(SecurityContext securityContext) {
    Assert.notNull(securityContext, "securityContext is required");
    setSecurityContext(securityContext);
  }

  @Override
  public <T> void beforeConcurrentHandling(ServerHttpExchange request, Callable<T> task) {
    if (this.securityContext == null) {
      setSecurityContext(this.securityContextHolderStrategy.getContext());
    }
  }

  @Override
  public <T> void preProcess(ServerHttpExchange request, Callable<T> task) {
    if (this.securityContext != null) {
      this.securityContextHolderStrategy.setContext(this.securityContext);
    }
  }

  @Override
  public <T> void postProcess(ServerHttpExchange request, Callable<T> task, @Nullable Object concurrentResult) {
    this.securityContextHolderStrategy.clearContext();
  }

  /**
   * Sets the {@link SecurityContextHolderStrategy} to use. The default action is to use
   * the {@link SecurityContextHolderStrategy} stored in {@link SecurityContextHolder}.
   *
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy is required");
    this.securityContextHolderStrategy = securityContextHolderStrategy;
  }

  private void setSecurityContext(SecurityContext securityContext) {
    this.securityContext = securityContext;
  }

}
