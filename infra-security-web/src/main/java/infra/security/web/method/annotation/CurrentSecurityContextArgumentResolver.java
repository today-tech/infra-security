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
import infra.security.core.annotation.AnnotationTemplateExpressionDefaults;
import infra.security.core.annotation.CurrentSecurityContext;
import infra.security.core.annotation.SecurityAnnotationScanner;
import infra.security.core.annotation.SecurityAnnotationScanners;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.stereotype.Controller;
import infra.util.Assert;
import infra.util.StringUtils;
import infra.web.ServerHttpExchange;
import infra.web.handler.method.HandlerParameter;
import infra.web.handler.method.ParameterResolvingStrategy;

/**
 * Allows resolving the {@link SecurityContext} using the {@link CurrentSecurityContext}
 * annotation. For example, the following {@link Controller}:
 *
 * <pre>{@code
 * @Controller
 * public class MyController {
 *     @RequestMapping("/im")
 *     public void security(@CurrentSecurityContext SecurityContext context) {
 *         // do something with context
 *     }
 * }
 * }</pre>
 *
 * it can also support the spring SPEL expression to get the value from SecurityContext
 * <pre>{@code
 * @Controller
 * public class MyController {
 *     @RequestMapping("/im")
 *     public void security(@CurrentSecurityContext(expression="authentication") Authentication authentication) {
 *         // do something with context
 *     }
 * }
 * }</pre>
 *
 * <p>
 * Will resolve the {@link SecurityContext} argument using
 * {@link SecurityContextHolder#getContext()} from the {@link SecurityContextHolder}. If
 * the {@link SecurityContext} is {@code null}, it will return {@code null}. If the types
 * do not match, {@code null} will be returned unless
 * {@link CurrentSecurityContext#errorOnInvalidType()} is {@code true} in which case a
 * {@link ClassCastException} will be thrown.
 * </p>
 *
 * @author Dan Zheng
 * @author DingHao
 */
public final class CurrentSecurityContextArgumentResolver implements ParameterResolvingStrategy {

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder.getContextHolderStrategy();

  private final ExpressionParser parser = new SpelExpressionParser();

  private final Class<CurrentSecurityContext> annotationType = CurrentSecurityContext.class;

  private SecurityAnnotationScanner<CurrentSecurityContext> scanner = SecurityAnnotationScanners
          .requireUnique(this.annotationType);

  private boolean useAnnotationTemplate = false;

  private @Nullable BeanResolver beanResolver;

  @Override
  public boolean supportsParameter(HandlerParameter resolvable) {
    return SecurityContext.class.isAssignableFrom(resolvable.getParameterType())
            || findMethodAnnotation(resolvable) != null;
  }

  @Override
  public @Nullable Object resolveArgument(ServerHttpExchange context, HandlerParameter resolvable) {
    SecurityContext securityContext = this.securityContextHolderStrategy.getContext();
    if (securityContext == null) {
      return null;
    }
    CurrentSecurityContext annotation = findMethodAnnotation(resolvable);
    if (annotation != null) {
      return resolveSecurityContextFromAnnotation(resolvable, annotation, securityContext);
    }

    return securityContext;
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
   * Set the {@link BeanResolver} to be used on the expressions
   *
   * @param beanResolver the {@link BeanResolver} to use
   */
  public void setBeanResolver(BeanResolver beanResolver) {
    Assert.notNull(beanResolver, "beanResolver is required");
    this.beanResolver = beanResolver;
  }

  /**
   * Configure CurrentSecurityContext template resolution
   * <p>
   * By default, this value is <code>null</code>, which indicates that templates should
   * not be resolved.
   *
   * @param templateDefaults - whether to resolve CurrentSecurityContext templates
   * parameters
   */
  public void setTemplateDefaults(AnnotationTemplateExpressionDefaults templateDefaults) {
    this.useAnnotationTemplate = templateDefaults != null;
    this.scanner = SecurityAnnotationScanners.requireUnique(CurrentSecurityContext.class, templateDefaults);
  }

  private @Nullable Object resolveSecurityContextFromAnnotation(HandlerParameter parameter,
          CurrentSecurityContext annotation, SecurityContext securityContext) {
    Object securityContextResult = securityContext;
    String expressionToParse = annotation.expression();
    if (StringUtils.isNotEmpty(expressionToParse)) {
      StandardEvaluationContext context = new StandardEvaluationContext();
      context.setRootObject(securityContext);
      context.setVariable("this", securityContext);
      if (this.beanResolver != null) {
        context.setBeanResolver(this.beanResolver);
      }
      Expression expression = this.parser.parseExpression(expressionToParse);
      securityContextResult = expression.getValue(context);
    }
    if (securityContextResult != null
            && !parameter.getParameterType().isAssignableFrom(securityContextResult.getClass())) {
      if (annotation.errorOnInvalidType()) {
        throw new ClassCastException(
                securityContextResult + " is not assignable to " + parameter.getParameterType());
      }
      return null;
    }
    return securityContextResult;
  }

  /**
   * Obtain the specified {@link Annotation} on the specified {@link MethodParameter}.
   *
   * @param parameter the {@link MethodParameter} to search for an {@link Annotation}
   * @return the {@link Annotation} that was found or null.
   */
  private @Nullable CurrentSecurityContext findMethodAnnotation(HandlerParameter parameter) {
    if (this.useAnnotationTemplate) {
      return this.scanner.scan(parameter.getMethodParameter().getParameter());
    }
    CurrentSecurityContext annotation = parameter.getParameterAnnotation(this.annotationType);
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
