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

import java.util.Collections;
import java.util.List;

import infra.http.HttpMethod;
import infra.util.Assert;
import infra.security.authorization.AuthorizationManager;
import infra.security.core.Authentication;
import infra.security.web.FilterInvocation;
import infra.security.web.util.matcher.RequestMatcher;
import infra.security.web.util.matcher.RequestMatcherEntry;
import infra.web.ServerHttpExchange;

/**
 * A {@link WebInvocationPrivilegeEvaluator} which delegates to a list of
 * {@link WebInvocationPrivilegeEvaluator} based on a
 * {@link RequestMatcher} evaluation
 *
 * @author Marcus Da Coregio
 * @deprecated please use {@link AuthorizationManagerWebInvocationPrivilegeEvaluator} and
 * adapt any delegate {@link WebInvocationPrivilegeEvaluator}s into
 * {@link AuthorizationManager}s
 */
@Deprecated
public final class RequestMatcherDelegatingWebInvocationPrivilegeEvaluator implements WebInvocationPrivilegeEvaluator {

  private final List<RequestMatcherEntry<List<WebInvocationPrivilegeEvaluator>>> delegates;

  public RequestMatcherDelegatingWebInvocationPrivilegeEvaluator(
          List<RequestMatcherEntry<List<WebInvocationPrivilegeEvaluator>>> requestMatcherPrivilegeEvaluatorsEntries) {
    Assert.notNull(requestMatcherPrivilegeEvaluatorsEntries, "requestMatcherPrivilegeEvaluators is required");
    for (RequestMatcherEntry<List<WebInvocationPrivilegeEvaluator>> entry : requestMatcherPrivilegeEvaluatorsEntries) {
      Assert.notNull(entry.getRequestMatcher(), "requestMatcher is required");
      Assert.notNull(entry.getEntry(), "webInvocationPrivilegeEvaluators is required");
    }
    this.delegates = requestMatcherPrivilegeEvaluatorsEntries;
  }

  /**
   * Determines whether the user represented by the supplied <tt>Authentication</tt>
   * object is allowed to invoke the supplied URI.
   * <p>
   * Uses the provided URI in the
   * {@link RequestMatcher#matches(ServerHttpExchange)}
   * for every {@code RequestMatcher} configured. If no {@code RequestMatcher} is
   * matched, or if there is not an available {@code WebInvocationPrivilegeEvaluator},
   * returns {@code true}.
   *
   * @param uri the URI excluding the context path (a default context path setting will
   * be used)
   * @return true if access is allowed, false if denied
   */
  @Override
  public boolean isAllowed(String uri, @Nullable Authentication authentication) {
    List<WebInvocationPrivilegeEvaluator> privilegeEvaluators = getDelegate(null, uri, null);
    if (privilegeEvaluators.isEmpty()) {
      return true;
    }
    for (WebInvocationPrivilegeEvaluator evaluator : privilegeEvaluators) {
      boolean isAllowed = evaluator.isAllowed(uri, authentication);
      if (!isAllowed) {
        return false;
      }
    }
    return true;
  }

  /**
   * Determines whether the user represented by the supplied <tt>Authentication</tt>
   * object is allowed to invoke the supplied URI.
   * <p>
   * Uses the provided URI in the
   * {@link RequestMatcher#matches(ServerHttpExchange)}
   * for every {@code RequestMatcher} configured. If no {@code RequestMatcher} is
   * matched, or if there is not an available {@code WebInvocationPrivilegeEvaluator},
   * returns {@code true}.
   *
   * @param uri the URI excluding the context path (a default context path setting will
   * be used)
   * @param contextPath the context path (may be null, in which case a default value
   * will be used).
   * @param method the HTTP method (or null, for any method)
   * @param authentication the <tt>Authentication</tt> instance whose authorities should
   * be used in evaluation whether access should be granted.
   * @return true if access is allowed, false if denied
   */
  @Override
  public boolean isAllowed(@Nullable String contextPath, String uri, @Nullable HttpMethod method, @Nullable Authentication authentication) {
    List<WebInvocationPrivilegeEvaluator> privilegeEvaluators = getDelegate(contextPath, uri, method);
    if (privilegeEvaluators.isEmpty()) {
      return true;
    }
    for (WebInvocationPrivilegeEvaluator evaluator : privilegeEvaluators) {
      boolean isAllowed = evaluator.isAllowed(contextPath, uri, method, authentication);
      if (!isAllowed) {
        return false;
      }
    }
    return true;
  }

  private List<WebInvocationPrivilegeEvaluator> getDelegate(@Nullable String contextPath, String uri, @Nullable HttpMethod method) {
    FilterInvocation filterInvocation = new FilterInvocation(contextPath, uri, null, method);
    ServerHttpExchange request = filterInvocation.context();
    for (RequestMatcherEntry<List<WebInvocationPrivilegeEvaluator>> delegate : this.delegates) {
      if (delegate.getRequestMatcher().matches(request)) {
        return delegate.getEntry();
      }
    }
    return Collections.emptyList();
  }

}
