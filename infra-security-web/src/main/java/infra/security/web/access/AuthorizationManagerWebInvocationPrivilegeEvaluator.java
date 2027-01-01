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

package infra.security.web.access;

import org.jspecify.annotations.Nullable;

import infra.http.HttpMethod;
import infra.util.Assert;

import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.AuthorizationResult;
import infra.security.core.Authentication;
import infra.security.web.FilterInvocation;
import infra.web.ServerHttpExchange;

/**
 * An implementation of {@link WebInvocationPrivilegeEvaluator} which delegates the checks
 * to an instance of {@link AuthorizationManager}
 *
 * @author Marcus Da Coregio
 */
public final class AuthorizationManagerWebInvocationPrivilegeEvaluator implements WebInvocationPrivilegeEvaluator {

  private final AuthorizationManager<ServerHttpExchange> authorizationManager;

  private HttpContextTransformer requestTransformer = HttpContextTransformer.IDENTITY;

  public AuthorizationManagerWebInvocationPrivilegeEvaluator(
      AuthorizationManager<ServerHttpExchange> authorizationManager) {
    Assert.notNull(authorizationManager, "authorizationManager is required");
    this.authorizationManager = authorizationManager;
  }

  @Override
  public boolean isAllowed(String uri, @Nullable Authentication authentication) {
    return isAllowed(null, uri, null, authentication);
  }

  @Override
  public boolean isAllowed(@Nullable String contextPath, String uri, @Nullable HttpMethod method, @Nullable Authentication authentication) {
    FilterInvocation filterInvocation = new FilterInvocation(contextPath, uri, null, method);
    ServerHttpExchange httpRequest = this.requestTransformer.transform(filterInvocation.context());
    AuthorizationResult result = this.authorizationManager.authorize(() -> authentication, httpRequest);
    return result == null || result.isGranted();
  }

  /**
   * Set a {@link HttpContextTransformer} to be used prior to passing to the
   * {@link AuthorizationManager}.
   *
   * @param requestTransformer the {@link HttpContextTransformer} to use.
   */
  public void setRequestTransformer(HttpContextTransformer requestTransformer) {
    Assert.notNull(requestTransformer, "requestTransformer is required");
    this.requestTransformer = requestTransformer;
  }

  /**
   * Used to transform the {@link ServerHttpExchange} prior to passing it into the
   * {@link AuthorizationManager}.
   */
  public interface HttpContextTransformer {

    HttpContextTransformer IDENTITY = request -> request;

    /**
     * Return the {@link ServerHttpExchange} that is passed into the
     * {@link AuthorizationManager}
     *
     * @param request the {@link ServerHttpExchange} created by the
     * {@link WebInvocationPrivilegeEvaluator}
     * @return the {@link ServerHttpExchange} that is passed into the
     * {@link AuthorizationManager}
     */
    ServerHttpExchange transform(ServerHttpExchange request);

  }

}
