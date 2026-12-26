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

package infra.security.authorization.method;

import org.aopalliance.intercept.MethodInvocation;
import org.jspecify.annotations.Nullable;

import infra.security.access.prepost.PostAuthorize;
import infra.security.access.prepost.PreAuthorize;
import infra.security.authorization.AuthorizationDeniedException;
import infra.security.authorization.AuthorizationResult;

/**
 * An interface used to define a strategy to handle denied method invocations
 *
 * @author Marcus da Coregio
 * @see PreAuthorize
 * @see PostAuthorize
 */
public interface MethodAuthorizationDeniedHandler {

  /**
   * Handle denied method invocations, implementations might either throw an
   * {@link AuthorizationDeniedException} or
   * a replacement result instead of invoking the method, e.g. a masked value.
   *
   * @param methodInvocation the {@link MethodInvocation} related to the authorization
   * denied
   * @param authorizationResult the authorization denied result
   * @return a replacement result for the denied method invocation, or null, or a
   * {@link reactor.core.publisher.Mono} for reactive applications
   */
  @Nullable Object handleDeniedInvocation(MethodInvocation methodInvocation, AuthorizationResult authorizationResult);

  /**
   * Handle denied method invocations, implementations might either throw an
   * {@link AuthorizationDeniedException} or
   * a replacement result instead of invoking the method, e.g. a masked value. By
   * default, this method invokes
   * {@link #handleDeniedInvocation(MethodInvocation, AuthorizationResult)}.
   *
   * @param methodInvocationResult the object containing the {@link MethodInvocation}
   * and the result produced
   * @param authorizationResult the authorization denied result
   * @return a replacement result for the denied method invocation, or null, or a
   * {@link reactor.core.publisher.Mono} for reactive applications
   */
  default @Nullable Object handleDeniedInvocationResult(MethodInvocationResult methodInvocationResult,
          AuthorizationResult authorizationResult) {
    return handleDeniedInvocation(methodInvocationResult.getMethodInvocation(), authorizationResult);
  }

}
