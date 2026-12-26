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

import org.aopalliance.aop.Advice;
import org.aopalliance.intercept.MethodInterceptor;
import org.aopalliance.intercept.MethodInvocation;
import org.jspecify.annotations.Nullable;
import org.reactivestreams.Publisher;

import java.lang.reflect.Method;

import infra.aop.Pointcut;
import infra.aop.support.AopUtils;
import infra.core.ParameterNameDiscoverer;
import infra.core.ReactiveAdapter;
import infra.core.ReactiveAdapterRegistry;
import infra.expression.EvaluationContext;
import infra.expression.Expression;
import infra.util.Assert;
import infra.security.access.expression.method.DefaultMethodSecurityExpressionHandler;
import infra.security.access.expression.method.MethodSecurityExpressionHandler;
import infra.security.access.expression.method.MethodSecurityExpressionOperations;
import infra.security.access.prepost.PreFilter;
import infra.security.core.annotation.AnnotationTemplateExpressionDefaults;
import infra.security.core.parameters.DefaultSecurityParameterNameDiscoverer;
import infra.util.StringUtils;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * A {@link MethodInterceptor} which filters a reactive method argument by evaluating an
 * expression from the {@link PreFilter} annotation.
 *
 * @author Evgeniy Cheban
 */
public final class PreFilterAuthorizationReactiveMethodInterceptor implements AuthorizationAdvisor {

  private final PreFilterExpressionAttributeRegistry registry = new PreFilterExpressionAttributeRegistry();

  private final Pointcut pointcut = AuthorizationMethodPointcuts.forAnnotations(PreFilter.class);

  private ParameterNameDiscoverer parameterNameDiscoverer = new DefaultSecurityParameterNameDiscoverer();

  private int order = AuthorizationInterceptorsOrder.PRE_FILTER.getOrder();

  public PreFilterAuthorizationReactiveMethodInterceptor() {
    this(new DefaultMethodSecurityExpressionHandler());
  }

  /**
   * Creates an instance.
   */
  public PreFilterAuthorizationReactiveMethodInterceptor(MethodSecurityExpressionHandler expressionHandler) {
    Assert.notNull(expressionHandler, "expressionHandler is required");
    this.registry.setExpressionHandler(expressionHandler);
  }

  /**
   * Configure pre/post-authorization template resolution
   * <p>
   * By default, this value is <code>null</code>, which indicates that templates should
   * not be resolved.
   *
   * @param defaults - whether to resolve pre/post-authorization templates parameters
   */
  public void setTemplateDefaults(AnnotationTemplateExpressionDefaults defaults) {
    this.registry.setTemplateDefaults(defaults);
  }

  /**
   * Sets the {@link ParameterNameDiscoverer}.
   *
   * @param parameterNameDiscoverer the {@link ParameterNameDiscoverer} to use
   */
  public void setParameterNameDiscoverer(ParameterNameDiscoverer parameterNameDiscoverer) {
    Assert.notNull(parameterNameDiscoverer, "parameterNameDiscoverer is required");
    this.parameterNameDiscoverer = parameterNameDiscoverer;
  }

  /**
   * Filters a reactive method argument by evaluating an expression from the
   * {@link PreFilter} annotation.
   *
   * @param mi the {@link MethodInvocation} to use
   * @return the {@link Publisher} to use
   */
  @Override
  public @Nullable Object invoke(MethodInvocation mi) throws Throwable {
    PreFilterExpressionAttributeRegistry.PreFilterExpressionAttribute attribute = this.registry.getAttribute(mi);
    if (attribute == null) {
      return ReactiveMethodInvocationUtils.proceed(mi);
    }
    FilterTarget filterTarget = findFilterTarget(attribute.getFilterTarget(), mi);
    Mono<EvaluationContext> toInvoke = ReactiveAuthenticationUtils.getAuthentication()
            .map((auth) -> this.registry.getExpressionHandler().createEvaluationContext(auth, mi));
    Method method = mi.getMethod();
    Class<?> type = filterTarget.value.getClass();
    Assert
            .state(Publisher.class.isAssignableFrom(type),
                    () -> String.format(
                            "The parameter type %s on %s must be an instance of org.reactivestreams.Publisher "
                                    + "(for example, a Mono or Flux) in order to support Reactor Context",
                            type, method));
    ReactiveAdapter adapter = ReactiveAdapterRegistry.getSharedInstance().getAdapter(type);
    if (isMultiValue(type, adapter)) {
      Flux<?> result = toInvoke
              .flatMapMany((ctx) -> filterMultiValue(filterTarget.value, attribute.getExpression(), ctx));
      mi.getArguments()[filterTarget.index] = (adapter != null) ? adapter.fromPublisher(result) : result;
    }
    else {
      Mono<?> result = toInvoke
              .flatMap((ctx) -> filterSingleValue(filterTarget.value, attribute.getExpression(), ctx));
      mi.getArguments()[filterTarget.index] = (adapter != null) ? adapter.fromPublisher(result) : result;
    }
    return ReactiveMethodInvocationUtils.proceed(mi);
  }

  private FilterTarget findFilterTarget(String name, MethodInvocation mi) {
    Object value = null;
    int index = 0;
    if (StringUtils.hasText(name)) {
      Object target = mi.getThis();
      Class<?> targetClass = (target != null) ? AopUtils.getTargetClass(target) : null;
      Method specificMethod = AopUtils.getMostSpecificMethod(mi.getMethod(), targetClass);
      @Nullable String @Nullable [] parameterNames = this.parameterNameDiscoverer.getParameterNames(specificMethod);
      if (parameterNames != null && parameterNames.length > 0) {
        @Nullable Object[] arguments = mi.getArguments();
        for (index = 0; index < parameterNames.length; index++) {
          if (name.equals(parameterNames[index])) {
            value = arguments[index];
            break;
          }
        }
        Assert.notNull(value,
                "Filter target was null, or no argument with name '" + name + "' found in method.");
      }
    }
    else {
      @Nullable Object[] arguments = mi.getArguments();
      Assert.state(arguments.length == 1,
              "Unable to determine the method argument for filtering. Specify the filter target.");
      value = arguments[0];
      Assert.notNull(value,
              "Filter target was null. Make sure you passing the correct value in the method argument.");
    }
    Assert.state(value instanceof Publisher<?>, "Filter target must be an instance of Publisher.");
    return new FilterTarget((Publisher<?>) value, index);
  }

  private boolean isMultiValue(Class<?> returnType, @Nullable ReactiveAdapter adapter) {
    if (Flux.class.isAssignableFrom(returnType)) {
      return true;
    }
    return adapter == null || adapter.isMultiValue();
  }

  private Mono<?> filterSingleValue(Publisher<?> filterTarget, Expression filterExpression, EvaluationContext ctx) {
    MethodSecurityExpressionOperations rootObject = (MethodSecurityExpressionOperations) ctx.getRootObject()
            .getValue();
    return Mono.from(filterTarget).filterWhen((filterObject) -> {
      if (rootObject != null) {
        rootObject.setFilterObject(filterObject);
      }
      return ReactiveExpressionUtils.evaluateAsBoolean(filterExpression, ctx);
    });
  }

  private Flux<?> filterMultiValue(Publisher<?> filterTarget, Expression filterExpression, EvaluationContext ctx) {
    MethodSecurityExpressionOperations rootObject = (MethodSecurityExpressionOperations) ctx.getRootObject()
            .getValue();
    return Flux.from(filterTarget).filterWhen((filterObject) -> {
      if (rootObject != null) {
        rootObject.setFilterObject(filterObject);
      }
      return ReactiveExpressionUtils.evaluateAsBoolean(filterExpression, ctx);
    });
  }

  @Override
  public Pointcut getPointcut() {
    return this.pointcut;
  }

  @Override
  public Advice getAdvice() {
    return this;
  }

  @Override
  public boolean isPerInstance() {
    return true;
  }

  @Override
  public int getOrder() {
    return this.order;
  }

  public void setOrder(int order) {
    this.order = order;
  }

  private static final class FilterTarget {

    private final Publisher<?> value;

    private final int index;

    private FilterTarget(Publisher<?> value, int index) {
      this.value = value;
      this.index = index;
    }

  }

}
