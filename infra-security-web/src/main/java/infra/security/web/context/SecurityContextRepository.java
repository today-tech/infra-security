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

import java.util.function.Supplier;

import infra.security.core.context.DeferredSecurityContext;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.util.function.SingletonSupplier;
import infra.web.ServerHttpExchange;

/**
 * Strategy used for persisting a {@link SecurityContext} between requests.
 * <p>
 * Used by {@link SecurityContextHolderFilter} to obtain the context which should be
 * used for the current thread of execution and to store the context once it has been
 * removed from thread-local storage and the request has completed.
 * <p>
 * The persistence mechanism used will depend on the implementation, but most commonly the
 * <tt>Session</tt> will be used to store the context.
 *
 * @author Luke Taylor
 * @see HttpSessionSecurityContextRepository
 */
public interface SecurityContextRepository {

  /**
   * Obtains the security context for the supplied request. For an unauthenticated user,
   * an empty context implementation should be returned. This method should not return
   * null.
   * <p>
   * The use of the <tt>HttpRequestResponseHolder</tt> parameter allows implementations
   * to return wrapped versions of the request or response (or both), allowing them to
   * access implementation-specific state for the request. The values obtained from the
   * holder will be passed on to the filter chain and also to the <tt>saveContext</tt>
   * method when it is finally called to allow implicit saves of the
   * <tt>SecurityContext</tt>. Implementations may wish to return a subclass of
   * {@link SaveContextOnUpdateOrErrorResponseWrapper} as the response object, which
   * guarantees that the context is persisted when an error or redirect occurs.
   * Implementations may allow passing in the original request response to allow
   * explicit saves.
   *
   * @param context holder for the current request and response for which
   * the context should be loaded.
   * @return The security context which should be used for the current request, never
   * null.
   * @deprecated Use {@link #loadDeferredContext(ServerHttpExchange)} instead.
   */
  @Deprecated
  SecurityContext loadContext(ServerHttpExchange context);

  /**
   * Defers loading the {@link SecurityContext} using the {@link ServerHttpExchange}
   * until it is needed by the application.
   *
   * @param context the {@link ServerHttpExchange} to load the {@link SecurityContext}
   * from
   * @return a {@link DeferredSecurityContext} that returns the {@link SecurityContext}
   * which cannot be null
   */
  default DeferredSecurityContext loadDeferredContext(ServerHttpExchange context) {
    Supplier<SecurityContext> supplier = () -> loadContext(context);
    return new SupplierDeferredSecurityContext(SingletonSupplier.of(supplier), SecurityContextHolder.getContextHolderStrategy());
  }

  /**
   * Stores the security context on completion of a request.
   *
   * @param context the non-null context which was obtained from the holder.
   */
  void saveContext(SecurityContext context, ServerHttpExchange http);

  /**
   * Allows the repository to be queried as to whether it contains a security context
   * for the current request.
   *
   * @param context the current request
   * @return true if a context is found for the request, false otherwise
   */
  boolean containsContext(ServerHttpExchange context);

}
