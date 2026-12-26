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

package infra.security.messaging.handler.invocation.reactive;

import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;
import infra.core.MethodParameter;
import infra.core.ReactiveAdapter;
import infra.core.ReactiveAdapterRegistry;
import infra.core.ResolvableType;
import infra.core.annotation.AnnotationUtils;
import infra.core.annotation.MergedAnnotations;
import infra.expression.BeanResolver;
import infra.expression.Expression;
import infra.expression.ExpressionParser;
import infra.expression.spel.standard.SpelExpressionParser;
import infra.expression.spel.support.StandardEvaluationContext;
import infra.messaging.Message;
import infra.messaging.handler.invocation.reactive.HandlerMethodArgumentResolver;
import infra.stereotype.Controller;
import infra.util.Assert;
import infra.util.ClassUtils;
import infra.util.StringUtils;

import java.lang.annotation.Annotation;

import infra.security.core.Authentication;
import infra.security.core.annotation.AnnotationTemplateExpressionDefaults;
import infra.security.core.annotation.AuthenticationPrincipal;
import infra.security.core.annotation.SecurityAnnotationScanner;
import infra.security.core.annotation.SecurityAnnotationScanners;
import infra.security.core.context.ReactiveSecurityContextHolder;
import infra.security.core.context.SecurityContext;
import reactor.core.publisher.Mono;

/**
 * Allows resolving the {@link Authentication#getPrincipal()} using the
 * {@link AuthenticationPrincipal} annotation. For example, the following
 * {@link Controller}:
 *
 * <pre>
 * &#64;Controller
 * public class MyController {
 *     &#64;MessageMapping("/im")
 *     public void im(@AuthenticationPrincipal CustomUser customUser) {
 *         // do something with CustomUser
 *     }
 * }
 * </pre>
 *
 * <p>
 * Will resolve the CustomUser argument using {@link Authentication#getPrincipal()} from
 * the {@link ReactiveSecurityContextHolder}. If the {@link Authentication} or
 * {@link Authentication#getPrincipal()} is null, it will return null. If the types do not
 * match, null will be returned unless
 * {@link AuthenticationPrincipal#errorOnInvalidType()} is true in which case a
 * {@link ClassCastException} will be thrown.
 *
 * <p>
 * Alternatively, users can create a custom meta annotation as shown below:
 *
 * <pre>
 * &#064;Target({ ElementType.PARAMETER })
 * &#064;Retention(RetentionPolicy.RUNTIME)
 * &#064;AuthenticationPrincipal
 * public @interface CurrentUser {
 * }
 * </pre>
 *
 * <p>
 * The custom annotation can then be used instead. For example:
 *
 * <pre>
 * &#64;Controller
 * public class MyController {
 *     &#64;MessageMapping("/im")
 *     public void im(@CurrentUser CustomUser customUser) {
 *         // do something with CustomUser
 *     }
 * }
 * </pre>
 *
 * @author Rob Winch
 * @author DingHao
 */
public class AuthenticationPrincipalArgumentResolver implements HandlerMethodArgumentResolver {

  private ExpressionParser parser = new SpelExpressionParser();

  private final Class<AuthenticationPrincipal> annotationType = AuthenticationPrincipal.class;

  private SecurityAnnotationScanner<AuthenticationPrincipal> scanner = SecurityAnnotationScanners
          .requireUnique(this.annotationType);

  private boolean useAnnotationTemplate = false;

  private @Nullable BeanResolver beanResolver;

  private ReactiveAdapterRegistry adapterRegistry = ReactiveAdapterRegistry.getSharedInstance();

  /**
   * Sets the {@link BeanResolver} to be used on the expressions
   *
   * @param beanResolver the {@link BeanResolver} to use
   */
  public void setBeanResolver(BeanResolver beanResolver) {
    this.beanResolver = beanResolver;
  }

  /**
   * Sets the {@link ReactiveAdapterRegistry} to be used.
   *
   * @param adapterRegistry the {@link ReactiveAdapterRegistry} to use. Cannot be null.
   * Default is {@link ReactiveAdapterRegistry#getSharedInstance()}
   */
  public void setAdapterRegistry(ReactiveAdapterRegistry adapterRegistry) {
    Assert.notNull(adapterRegistry, "adapterRegistry is required");
    this.adapterRegistry = adapterRegistry;
  }

  @Override
  public boolean supportsParameter(MethodParameter parameter) {
    return findMethodAnnotation(parameter) != null;
  }

  @Override
  @SuppressWarnings("NullAway") // https://github.com/uber/NullAway/issues/1290
  public Mono<Object> resolveArgument(MethodParameter parameter, Message<?> message) {
    ReactiveAdapter adapter = this.adapterRegistry.getAdapter(parameter.getParameterType());
    // @formatter:off
		return ReactiveSecurityContextHolder.getContext()
				.mapNotNull(SecurityContext::getAuthentication)
				.flatMap((a) -> {
					Object p = resolvePrincipal(parameter, a.getPrincipal());
					Mono<Object> principal = Mono.justOrEmpty(p);
					return (adapter != null) ? Mono.just(adapter.fromPublisher(principal)) : principal;
				});
		// @formatter:on
  }

  private @Nullable Object resolvePrincipal(MethodParameter parameter, @Nullable Object principal) {
    AuthenticationPrincipal authPrincipal = findMethodAnnotation(parameter);
    if (authPrincipal == null) {
      return null;
    }
    String expressionToParse = authPrincipal.expression();
    if (StringUtils.isNotEmpty(expressionToParse)) {
      StandardEvaluationContext context = new StandardEvaluationContext();
      context.setRootObject(principal);
      context.setVariable("this", principal);
      context.setBeanResolver(this.beanResolver);
      Expression expression = this.parser.parseExpression(expressionToParse);
      principal = expression.getValue(context);
    }
    if (isInvalidType(parameter, principal)) {
      if (authPrincipal.errorOnInvalidType()) {
        throw new ClassCastException(principal + " is not assignable to " + parameter.getParameterType());
      }
      return null;
    }
    return principal;
  }

  private boolean isInvalidType(MethodParameter parameter, @Nullable Object principal) {
    if (principal == null) {
      return false;
    }
    Class<?> typeToCheck = parameter.getParameterType();
    boolean isParameterPublisher = Publisher.class.isAssignableFrom(parameter.getParameterType());
    if (isParameterPublisher) {
      ResolvableType resolvableType = ResolvableType.forMethodParameter(parameter);
      Class<?> genericType = resolvableType.resolveGeneric(0);
      if (genericType == null) {
        return false;
      }
      typeToCheck = genericType;
    }
    return !ClassUtils.isAssignable(typeToCheck, principal.getClass());
  }

  /**
   * Configure AuthenticationPrincipal template resolution
   * <p>
   * By default, this value is <code>null</code>, which indicates that templates should
   * not be resolved.
   *
   * @param templateDefaults - whether to resolve AuthenticationPrincipal templates
   * parameters
   */
  public void setTemplateDefaults(AnnotationTemplateExpressionDefaults templateDefaults) {
    this.useAnnotationTemplate = templateDefaults != null;
    this.scanner = SecurityAnnotationScanners.requireUnique(AuthenticationPrincipal.class, templateDefaults);
  }

  /**
   * Obtains the specified {@link Annotation} on the specified {@link MethodParameter}.
   * {@link MethodParameter}
   *
   * @param parameter the {@link MethodParameter} to search for an {@link Annotation}
   * @return the {@link Annotation} that was found or null.
   */
  private @Nullable AuthenticationPrincipal findMethodAnnotation(MethodParameter parameter) {
    if (this.useAnnotationTemplate) {
      return this.scanner.scan(parameter.getParameter());
    }
    AuthenticationPrincipal annotation = parameter.getParameterAnnotation(this.annotationType);
    if (annotation != null) {
      return annotation;
    }
    Annotation[] annotationsToSearch = parameter.getParameterAnnotations();
    for (Annotation toSearch : annotationsToSearch) {
      annotation = AnnotationUtils.findAnnotation(toSearch.annotationType(), this.annotationType);
      if (annotation != null) {
        return MergedAnnotations.from(toSearch).get(this.annotationType).synthesize();
      }
    }
    return null;
  }

}
