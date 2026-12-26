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

import java.lang.reflect.Method;
import java.util.Collection;
import java.util.Collections;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

import infra.util.MethodClassKey;
import infra.util.Assert;
import infra.security.access.annotation.Secured;
import infra.security.authorization.AuthoritiesAuthorizationManager;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.AuthorizationResult;
import infra.security.core.Authentication;
import infra.security.core.annotation.SecurityAnnotationScanner;
import infra.security.core.annotation.SecurityAnnotationScanners;

/**
 * An {@link AuthorizationManager} which can determine if an {@link Authentication} may
 * invoke the {@link MethodInvocation} by evaluating if the {@link Authentication}
 * contains a specified authority from the INFRA Security's {@link Secured} annotation.
 *
 * @author Evgeniy Cheban
 * @author DingHao
 */
public final class SecuredAuthorizationManager implements AuthorizationManager<MethodInvocation> {

  private AuthorizationManager<Collection<String>> authoritiesAuthorizationManager = new AuthoritiesAuthorizationManager();

  private final Map<MethodClassKey, Set<String>> cachedAuthorities = new ConcurrentHashMap<>();

  private final SecurityAnnotationScanner<Secured> scanner = SecurityAnnotationScanners.requireUnique(Secured.class);

  /**
   * Sets an {@link AuthorizationManager} that accepts a collection of authority
   * strings.
   *
   * @param authoritiesAuthorizationManager the {@link AuthorizationManager} that
   * accepts a collection of authority strings to use
   */
  public void setAuthoritiesAuthorizationManager(
          AuthorizationManager<Collection<String>> authoritiesAuthorizationManager) {
    Assert.notNull(authoritiesAuthorizationManager, "authoritiesAuthorizationManager is required");
    this.authoritiesAuthorizationManager = authoritiesAuthorizationManager;
  }

  @Override
  public @Nullable AuthorizationResult authorize(Supplier<? extends @Nullable Authentication> authentication,
          MethodInvocation mi) {
    Set<String> authorities = getAuthorities(mi);
    return authorities.isEmpty() ? null
            : this.authoritiesAuthorizationManager.authorize(authentication, authorities);
  }

  private Set<String> getAuthorities(MethodInvocation methodInvocation) {
    Method method = methodInvocation.getMethod();
    Object target = methodInvocation.getThis();
    Class<?> targetClass = (target != null) ? target.getClass() : null;
    MethodClassKey cacheKey = new MethodClassKey(method, targetClass);
    return this.cachedAuthorities.computeIfAbsent(cacheKey, (k) -> resolveAuthorities(method, targetClass));
  }

  private Set<String> resolveAuthorities(Method method, @Nullable Class<?> targetClass) {
    Secured secured = findSecuredAnnotation(method, targetClass);
    return (secured != null) ? Set.of(secured.value()) : Collections.emptySet();
  }

  private @Nullable Secured findSecuredAnnotation(Method method, @Nullable Class<?> targetClass) {
    Class<?> targetClassToUse = (targetClass != null) ? targetClass : method.getDeclaringClass();
    return this.scanner.scan(method, targetClassToUse);
  }

}
