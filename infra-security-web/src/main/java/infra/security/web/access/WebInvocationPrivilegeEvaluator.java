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

package infra.security.web.access;

import org.jspecify.annotations.Nullable;

import infra.http.HttpMethod;
import infra.security.core.Authentication;

/**
 * Allows users to determine whether they have privileges for a given web URI.
 *
 * @author Luke Taylor
 */
public interface WebInvocationPrivilegeEvaluator {

  /**
   * Determines whether the user represented by the supplied <tt>Authentication</tt>
   * object is allowed to invoke the supplied URI.
   * <p>
   * Note this will only match authorization rules that don't require a certain
   * {@code HttpMethod}.
   *
   * @param uri the URI excluding the context path (a default context path setting will
   * be used)
   */
  boolean isAllowed(String uri, @Nullable Authentication authentication);

  /**
   * Determines whether the user represented by the supplied <tt>Authentication</tt>
   * object is allowed to invoke the supplied URI, with the given parameters.
   *
   * @param uri the URI excluding the context path
   * @param contextPath the context path (may be null).
   * @param method the HTTP method (or null, for any method)
   * @param authentication the <tt>Authentication</tt> instance whose authorities should
   * be used in evaluation whether access should be granted.
   * @return true if access is allowed, false if denied
   */
  boolean isAllowed(@Nullable String contextPath, String uri, @Nullable HttpMethod method, @Nullable Authentication authentication);

}
