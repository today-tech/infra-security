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

package infra.security.web.method.annotation;

import org.jspecify.annotations.Nullable;

import java.lang.annotation.Annotation;

import infra.core.MethodParameter;
import infra.core.annotation.AnnotationUtils;
import infra.core.annotation.MergedAnnotations;
import infra.expression.BeanResolver;
import infra.expression.Expression;
import infra.expression.ExpressionParser;
import infra.expression.spel.standard.SpelExpressionParser;
import infra.expression.spel.support.StandardEvaluationContext;
import infra.security.core.Authentication;
import infra.security.core.annotation.AnnotationTemplateExpressionDefaults;
import infra.security.core.annotation.AuthenticationPrincipal;
import infra.security.core.annotation.SecurityAnnotationScanner;
import infra.security.core.annotation.SecurityAnnotationScanners;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.stereotype.Controller;
import infra.util.Assert;
import infra.util.ClassUtils;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;
import infra.web.handler.method.HandlerParameter;
import infra.web.handler.method.ParameterResolvingStrategy;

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
 * the {@link SecurityContextHolder}. If the {@link Authentication} or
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
public final class AuthenticationPrincipalArgumentResolver implements ParameterResolvingStrategy {

  private final Class<AuthenticationPrincipal> annotationType = AuthenticationPrincipal.class;

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
          .getContextHolderStrategy();

  private ExpressionParser parser = new SpelExpressionParser();

  private SecurityAnnotationScanner<AuthenticationPrincipal> scanner = SecurityAnnotationScanners
          .requireUnique(AuthenticationPrincipal.class);

  private boolean useAnnotationTemplate = false;

  private @Nullable BeanResolver beanResolver;

  @Override
  public @Nullable Object resolveArgument(ServerHttpExchange request, HandlerParameter resolvable) {
    Authentication authentication = this.securityContextHolderStrategy.getContext().getAuthentication();
    if (authentication == null) {
      return null;
    }
    Object principal = authentication.getPrincipal();
    AuthenticationPrincipal annotation = findMethodAnnotation(resolvable);
    Assert.state(annotation != null, "@AuthenticationPrincipal is required. Call supportsParameter first.");
    String expressionToParse = annotation.expression();
    if (StringUtils.isNotEmpty(expressionToParse)) {
      StandardEvaluationContext context = new StandardEvaluationContext();
      context.setRootObject(principal);
      context.setVariable("this", principal);
      if (this.beanResolver != null) {
        context.setBeanResolver(this.beanResolver);
      }
      Expression expression = this.parser.parseExpression(expressionToParse);
      principal = expression.getValue(context);
    }
    if (principal != null && !ClassUtils.isAssignable(resolvable.getParameterType(), principal.getClass())) {
      if (annotation.errorOnInvalidType()) {
        throw new ClassCastException(principal + " is not assignable to " + resolvable.getParameterType());
      }
      return null;
    }
    return principal;
  }

  @Override
  public boolean supportsParameter(HandlerParameter parameter) {
    return findMethodAnnotation(parameter) != null;
  }

  /**
   * Sets the {@link BeanResolver} to be used on the expressions
   *
   * @param beanResolver the {@link BeanResolver} to use
   */
  public void setBeanResolver(BeanResolver beanResolver) {
    this.beanResolver = beanResolver;
  }

  /**
   * Sets the {@link SecurityContextHolderStrategy} to use. The default action is to use
   * the {@link SecurityContextHolderStrategy} stored in {@link SecurityContextHolder}.
   *
   */
  public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy is required");
    this.securityContextHolderStrategy = securityContextHolderStrategy;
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
    this.scanner = SecurityAnnotationScanners.requireUnique(AuthenticationPrincipal.class, templateDefaults);
    this.useAnnotationTemplate = templateDefaults != null;
  }

  /**
   * Obtains the specified {@link Annotation} on the specified {@link MethodParameter}.
   * {@link MethodParameter}
   *
   * @param parameter the {@link MethodParameter} to search for an {@link Annotation}
   * @return the {@link Annotation} that was found or null.
   */
  private @Nullable AuthenticationPrincipal findMethodAnnotation(HandlerParameter parameter) {
    if (this.useAnnotationTemplate) {
      return this.scanner.scan(parameter.getMethodParameter().getParameter());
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
