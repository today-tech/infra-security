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

package infra.security.core.parameters;

import org.jspecify.annotations.Nullable;

import java.lang.annotation.Annotation;
import java.lang.reflect.AccessibleObject;
import java.lang.reflect.Constructor;
import java.lang.reflect.Executable;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import infra.core.BridgeMethodResolver;
import infra.core.CompositeParameterNameDiscoverer;
import infra.core.ParameterNameDiscoverer;
import infra.core.annotation.AnnotationUtils;
import infra.util.Assert;
import infra.util.ReflectionUtils;

/**
 * Allows finding parameter names using the value attribute of any number of
 * {@link Annotation} instances. This is useful when needing to discover the parameter
 * names of interfaces with INFRA Security's method level security. For example, consider
 * the following:
 *
 * <pre>
 * import infra.security.access.method.P;
 *
 * {@code @PostAuthorize("#to == returnObject.to")}
 * public Message findMessageByTo(@P("to") String to);
 * </pre>
 *
 * We can make this possible using the following {@link AnnotationParameterNameDiscoverer}
 * :
 *
 * <pre>
 * ParameterAnnotationsNameDiscoverer discoverer = new ParameterAnnotationsNameDiscoverer(
 * 		&quot;infra.security.access.method.P&quot;);
 * </pre>
 *
 * <p>
 * It is common for users to use {@link AnnotationParameterNameDiscoverer} in conjunction
 * with {@link CompositeParameterNameDiscoverer}. In fact, INFRA Security's
 * {@link DefaultSecurityParameterNameDiscoverer} (which is used by default with method
 * level security) extends {@link CompositeParameterNameDiscoverer} and will
 * automatically support both {@link P} and Infra Data's Param annotation if it is found
 * on the classpath.
 * </p>
 *
 * <p>
 * It is important to note that if a single parameter name has a supported annotation on
 * it then all methods are resolved using {@link AnnotationParameterNameDiscoverer}. For
 * example, consider the following:
 * </p>
 *
 * <pre>
 * import infra.security.access.method.P;
 *
 * {@code @PostAuthorize("#to == returnObject.to")}
 * public Message findMessageByToAndFrom(@P("to") User to, User from);
 * </pre>
 *
 * <p>
 * The result of finding parameters on the previous sample will be
 * <code>new String[] { "to", null}</code> since only a single parameter contains an
 * annotation. This is mostly due to the fact that the fallbacks for
 * {@link CompositeParameterNameDiscoverer} are an all or nothing operation.
 * </p>
 *
 * @author Rob Winch
 * @see DefaultSecurityParameterNameDiscoverer
 */
public class AnnotationParameterNameDiscoverer extends ParameterNameDiscoverer {

  private static final ParameterNameFactory<Constructor<?>> CONSTRUCTOR_METHODPARAM_FACTORY = Constructor::getParameterAnnotations;

  private static final ParameterNameFactory<Method> METHOD_METHODPARAM_FACTORY = Method::getParameterAnnotations;

  private final Set<String> annotationClassesToUse;

  public AnnotationParameterNameDiscoverer(String... annotationClassToUse) {
    this(new HashSet<>(Arrays.asList(annotationClassToUse)));
  }

  public AnnotationParameterNameDiscoverer(Set<String> annotationClassesToUse) {
    Assert.notEmpty(annotationClassesToUse, "annotationClassesToUse cannot be null or empty");
    this.annotationClassesToUse = annotationClassesToUse;
  }

  @Override
  public String @Nullable [] getParameterNames(Executable executable) {
    if (executable instanceof Method method) {
      return getParameterNames(method);
    }

    return getParameterNames((Constructor<?>) executable);
  }

  public String @Nullable [] getParameterNames(Method method) {
    Method originalMethod = BridgeMethodResolver.findBridgedMethod(method);
    String[] paramNames = lookupParameterNames(METHOD_METHODPARAM_FACTORY, originalMethod);
    if (paramNames != null) {
      return paramNames;
    }
    Class<?> declaringClass = method.getDeclaringClass();
    Class<?>[] interfaces = declaringClass.getInterfaces();
    for (Class<?> intrfc : interfaces) {
      Method intrfcMethod = ReflectionUtils.findMethod(intrfc, method.getName(), method.getParameterTypes());
      if (intrfcMethod != null) {
        return lookupParameterNames(METHOD_METHODPARAM_FACTORY, intrfcMethod);
      }
    }
    return paramNames;
  }

  public String @Nullable [] getParameterNames(Constructor<?> constructor) {
    return lookupParameterNames(CONSTRUCTOR_METHODPARAM_FACTORY, constructor);
  }

  /**
   * Gets the parameter names or null if not found.
   *
   * @param parameterNameFactory the {@link ParameterNameFactory} to use
   * @param t the {@link AccessibleObject} to find the parameter names on (i.e. Method
   * or Constructor)
   * @return the parameter names or null
   */
  private <T extends AccessibleObject> String @Nullable [] lookupParameterNames(
          ParameterNameFactory<T> parameterNameFactory, T t) {
    Annotation[][] parameterAnnotations = parameterNameFactory.findParameterAnnotations(t);
    int parameterCount = parameterAnnotations.length;
    String[] paramNames = new String[parameterCount];
    boolean found = false;
    for (int i = 0; i < parameterCount; i++) {
      Annotation[] annotations = parameterAnnotations[i];
      String parameterName = findParameterName(annotations);
      if (parameterName != null) {
        found = true;
        paramNames[i] = parameterName;
      }
    }
    return found ? paramNames : null;
  }

  /**
   * Finds the parameter name from the provided {@link Annotation}s or null if it could
   * not find it. The search is done by looking at the value property of the
   * {@link #annotationClassesToUse}.
   *
   * @param parameterAnnotations the {@link Annotation}'s to search.
   */
  private @Nullable String findParameterName(Annotation[] parameterAnnotations) {
    for (Annotation paramAnnotation : parameterAnnotations) {
      if (this.annotationClassesToUse.contains(paramAnnotation.annotationType().getName())) {
        return (String) AnnotationUtils.getValue(paramAnnotation, "value");
      }
    }
    return null;
  }

  /**
   * Strategy interface for looking up the parameter names.
   *
   * @param <T> the type to inspect (i.e. {@link Method} or {@link Constructor})
   * @author Rob Winch
   */
  @FunctionalInterface
  private interface ParameterNameFactory<T extends AccessibleObject> {

    /**
     * Gets the {@link Annotation}s at a specified index
     */
    Annotation[][] findParameterAnnotations(T t);

  }

}
