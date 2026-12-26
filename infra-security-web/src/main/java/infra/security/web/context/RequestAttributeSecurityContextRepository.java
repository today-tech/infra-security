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

import infra.core.AttributeAccessor;
import infra.util.Assert;
import infra.security.core.context.DeferredSecurityContext;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.web.ServerHttpExchange;

/**
 * Stores the {@link SecurityContext} on a
 * {@link AttributeAccessor#setAttribute(String, Object)} so that it can be
 * restored when different dispatch types occur. It will not be available on subsequent
 * requests.
 * <p>
 * Unlike {@link HttpSessionSecurityContextRepository} this filter has no need to persist
 * the {@link SecurityContext} on the response being committed because the
 * {@link SecurityContext} will not be available for subsequent requests for
 * {@link RequestAttributeSecurityContextRepository}.
 *
 * @author Rob Winch
 */
public final class RequestAttributeSecurityContextRepository implements SecurityContextRepository {

  /**
   * The default request attribute name to use.
   */
  public static final String DEFAULT_REQUEST_ATTR_NAME = RequestAttributeSecurityContextRepository.class.getName()
          .concat(".INFRA_SECURITY_CONTEXT");

  private final String requestAttributeName;

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

  /**
   * Creates a new instance using {@link #DEFAULT_REQUEST_ATTR_NAME}.
   */
  public RequestAttributeSecurityContextRepository() {
    this(DEFAULT_REQUEST_ATTR_NAME);
  }

  /**
   * Creates a new instance with the specified request attribute name.
   *
   * @param requestAttributeName the request attribute name to set to the
   * {@link SecurityContext}.
   */
  public RequestAttributeSecurityContextRepository(String requestAttributeName) {
    this.requestAttributeName = requestAttributeName;
  }

  @Override
  public boolean containsContext(ServerHttpExchange context) {
    return getContext(context) != null;
  }

  /**
   * @deprecated please see {@link SecurityContextRepository#loadContext}
   */
  @Override
  @Deprecated
  public SecurityContext loadContext(ServerHttpExchange context) {
    return loadDeferredContext(context).get();
  }

  @Override
  public DeferredSecurityContext loadDeferredContext(ServerHttpExchange context) {
    Supplier<@Nullable SecurityContext> supplier = () -> getContext(context);
    return new SupplierDeferredSecurityContext(supplier, this.securityContextHolderStrategy);
  }

  private @Nullable SecurityContext getContext(ServerHttpExchange request) {
    return (SecurityContext) request.getAttribute(this.requestAttributeName);
  }

  @Override
  public void saveContext(SecurityContext context, ServerHttpExchange http) {
    http.setAttribute(this.requestAttributeName, context);
  }

  /**
   * Sets the {@link SecurityContextHolderStrategy} to use. The default action is to use
   * the {@link SecurityContextHolderStrategy} stored in {@link SecurityContextHolder}.
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy is required");
    this.securityContextHolderStrategy = securityContextHolderStrategy;
  }

}
