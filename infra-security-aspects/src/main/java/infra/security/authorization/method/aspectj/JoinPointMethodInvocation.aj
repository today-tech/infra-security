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

package infra.security.authorization.method.aspectj;

import org.aopalliance.intercept.MethodInvocation;
import org.aspectj.lang.JoinPoint;
import org.aspectj.lang.Signature;
import org.aspectj.lang.reflect.CodeSignature;
import org.jspecify.annotations.Nullable;

import java.lang.reflect.AccessibleObject;
import java.lang.reflect.Method;
import java.util.function.Supplier;

final class JoinPointMethodInvocation implements MethodInvocation {

  private final JoinPoint jp;

  private @Nullable Method method;

  private final Object target;

  private final Supplier<Object> proceed;

  JoinPointMethodInvocation(JoinPoint jp, Supplier<Object> proceed) {
    this.jp = jp;
    if (jp.getTarget() != null) {
      this.target = jp.getTarget();
    }
    else {
      // SEC-1295: target may be null if an ITD is in use
      this.target = jp.getSignature().getDeclaringType();
    }
    this.proceed = proceed;
  }

  @Override
  public Method getMethod() {
    Method method = this.method;
    if (method == null) {
      method = resolveMethod(jp);
      this.method = method;
    }
    return method;
  }

  @Override
  public @Nullable Object[] getArguments() {
    return this.jp.getArgs();
  }

  @Override
  public AccessibleObject getStaticPart() {
    return getMethod();
  }

  @Override
  public @Nullable Object getThis() {
    return this.target;
  }

  @Override
  public @Nullable Object proceed() {
    return this.proceed.get();
  }

  private static Method resolveMethod(JoinPoint jp) {
    Signature signature = jp.getStaticPart().getSignature();
    String targetMethodName = signature.getName();
    Class<?>[] types = ((CodeSignature) signature).getParameterTypes();
    Class<?> declaringType = signature.getDeclaringType();
    Method method = findMethod(targetMethodName, declaringType, types);
    if (method == null) {
      throw new IllegalStateException("Could not obtain target method from JoinPoint: '" + jp + "'");
    }
    return method;
  }

  private static @Nullable Method findMethod(String name, Class<?> declaringType, Class<?>[] params) {
    Method method = null;
    try {
      method = declaringType.getMethod(name, params);
    }
    catch (NoSuchMethodException ignored) {
    }
    if (method == null) {
      try {
        method = declaringType.getDeclaredMethod(name, params);
      }
      catch (NoSuchMethodException ignored) {
      }
    }
    return method;
  }
}
