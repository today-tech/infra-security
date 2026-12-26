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

package infra.security.config.annotation.method.configuration;

import org.aopalliance.intercept.MethodInterceptor;
import org.aopalliance.intercept.MethodInvocation;

import infra.aop.AopInfrastructureBean;
import infra.aop.Pointcut;
import infra.beans.BeansException;
import infra.beans.factory.ObjectProvider;
import infra.beans.factory.annotation.Autowired;
import infra.beans.factory.config.BeanDefinition;
import infra.context.ApplicationContext;
import infra.context.ApplicationContextAware;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Fallback;
import infra.context.annotation.Role;
import infra.security.access.expression.method.DefaultMethodSecurityExpressionHandler;
import infra.security.access.expression.method.MethodSecurityExpressionHandler;
import infra.security.authentication.ReactiveAuthenticationManager;
import infra.security.authorization.ReactiveAuthorizationManager;
import infra.security.authorization.method.AuthorizationManagerAfterReactiveMethodInterceptor;
import infra.security.authorization.method.AuthorizationManagerBeforeReactiveMethodInterceptor;
import infra.security.authorization.method.MethodInvocationResult;
import infra.security.authorization.method.PostAuthorizeReactiveAuthorizationManager;
import infra.security.authorization.method.PostFilterAuthorizationReactiveMethodInterceptor;
import infra.security.authorization.method.PreAuthorizeReactiveAuthorizationManager;
import infra.security.authorization.method.PreFilterAuthorizationReactiveMethodInterceptor;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.core.GrantedAuthorityDefaults;
import infra.security.core.annotation.AnnotationTemplateExpressionDefaults;

/**
 * Configuration for a {@link ReactiveAuthenticationManager} based Method Security.
 *
 * @author Evgeniy Cheban
 */
@Configuration(value = "_reactiveMethodSecurityConfiguration", proxyBeanMethods = false)
final class ReactiveAuthorizationManagerMethodSecurityConfiguration
        implements AopInfrastructureBean, ApplicationContextAware {

  private static final Pointcut preFilterPointcut = new PreFilterAuthorizationReactiveMethodInterceptor()
          .getPointcut();

  private static final Pointcut preAuthorizePointcut = AuthorizationManagerBeforeReactiveMethodInterceptor
          .preAuthorize()
          .getPointcut();

  private static final Pointcut postAuthorizePointcut = AuthorizationManagerAfterReactiveMethodInterceptor
          .postAuthorize()
          .getPointcut();

  private static final Pointcut postFilterPointcut = new PostFilterAuthorizationReactiveMethodInterceptor()
          .getPointcut();

  private PreFilterAuthorizationReactiveMethodInterceptor preFilterMethodInterceptor = new PreFilterAuthorizationReactiveMethodInterceptor();

  private PreAuthorizeReactiveAuthorizationManager preAuthorizeAuthorizationManager = new PreAuthorizeReactiveAuthorizationManager();

  private PostAuthorizeReactiveAuthorizationManager postAuthorizeAuthorizationManager = new PostAuthorizeReactiveAuthorizationManager();

  private PostFilterAuthorizationReactiveMethodInterceptor postFilterMethodInterceptor = new PostFilterAuthorizationReactiveMethodInterceptor();

  private final AuthorizationManagerBeforeReactiveMethodInterceptor preAuthorizeMethodInterceptor;

  private final AuthorizationManagerAfterReactiveMethodInterceptor postAuthorizeMethodInterceptor;

  ReactiveAuthorizationManagerMethodSecurityConfiguration(
          ObjectProvider<MethodSecurityExpressionHandler> expressionHandlers,
          ObjectProvider<ObjectPostProcessor<ReactiveAuthorizationManager<MethodInvocation>>> preAuthorizePostProcessor,
          ObjectProvider<ObjectPostProcessor<ReactiveAuthorizationManager<MethodInvocationResult>>> postAuthorizePostProcessor) {
    MethodSecurityExpressionHandler expressionHandler = expressionHandlers.getIfUnique();
    if (expressionHandler != null) {
      this.preFilterMethodInterceptor = new PreFilterAuthorizationReactiveMethodInterceptor(expressionHandler);
      this.preAuthorizeAuthorizationManager = new PreAuthorizeReactiveAuthorizationManager(expressionHandler);
      this.postFilterMethodInterceptor = new PostFilterAuthorizationReactiveMethodInterceptor(expressionHandler);
      this.postAuthorizeAuthorizationManager = new PostAuthorizeReactiveAuthorizationManager(expressionHandler);
    }
    ReactiveAuthorizationManager<MethodInvocation> preAuthorize = preAuthorizePostProcessor
            .getIfUnique(ObjectPostProcessor::identity)
            .postProcess(this.preAuthorizeAuthorizationManager);
    this.preAuthorizeMethodInterceptor = AuthorizationManagerBeforeReactiveMethodInterceptor
            .preAuthorize(preAuthorize);
    ReactiveAuthorizationManager<MethodInvocationResult> postAuthorize = postAuthorizePostProcessor
            .getIfAvailable(ObjectPostProcessor::identity)
            .postProcess(this.postAuthorizeAuthorizationManager);
    this.postAuthorizeMethodInterceptor = AuthorizationManagerAfterReactiveMethodInterceptor
            .postAuthorize(postAuthorize);
  }

  @Override
  public void setApplicationContext(ApplicationContext context) throws BeansException {
    this.preAuthorizeAuthorizationManager.setApplicationContext(context);
    this.postAuthorizeAuthorizationManager.setApplicationContext(context);
  }

  @Autowired(required = false)
  void setTemplateDefaults(AnnotationTemplateExpressionDefaults templateDefaults) {
    this.preFilterMethodInterceptor.setTemplateDefaults(templateDefaults);
    this.preAuthorizeAuthorizationManager.setTemplateDefaults(templateDefaults);
    this.postAuthorizeAuthorizationManager.setTemplateDefaults(templateDefaults);
    this.postFilterMethodInterceptor.setTemplateDefaults(templateDefaults);
  }

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static MethodInterceptor preFilterAuthorizationMethodInterceptor(
          ObjectProvider<ReactiveAuthorizationManagerMethodSecurityConfiguration> _reactiveMethodSecurityConfiguration) {
    return new DeferringMethodInterceptor<>(preFilterPointcut,
            () -> _reactiveMethodSecurityConfiguration.get().preFilterMethodInterceptor);
  }

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static MethodInterceptor preAuthorizeAuthorizationMethodInterceptor(
          ObjectProvider<ReactiveAuthorizationManagerMethodSecurityConfiguration> _reactiveMethodSecurityConfiguration) {
    return new DeferringMethodInterceptor<>(preAuthorizePointcut,
            () -> _reactiveMethodSecurityConfiguration.get().preAuthorizeMethodInterceptor);
  }

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static MethodInterceptor postFilterAuthorizationMethodInterceptor(
          ObjectProvider<ReactiveAuthorizationManagerMethodSecurityConfiguration> _reactiveMethodSecurityConfiguration) {
    return new DeferringMethodInterceptor<>(postFilterPointcut,
            () -> _reactiveMethodSecurityConfiguration.get().postFilterMethodInterceptor);
  }

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static MethodInterceptor postAuthorizeAuthorizationMethodInterceptor(
          ObjectProvider<ReactiveAuthorizationManagerMethodSecurityConfiguration> _reactiveMethodSecurityConfiguration) {
    return new DeferringMethodInterceptor<>(postAuthorizePointcut,
            () -> _reactiveMethodSecurityConfiguration.get().postAuthorizeMethodInterceptor);
  }

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  @Fallback
  static DefaultMethodSecurityExpressionHandler methodSecurityExpressionHandler(
          @Autowired(required = false) GrantedAuthorityDefaults grantedAuthorityDefaults) {
    DefaultMethodSecurityExpressionHandler handler = new DefaultMethodSecurityExpressionHandler();
    if (grantedAuthorityDefaults != null) {
      handler.setDefaultRolePrefix(grantedAuthorityDefaults.getRolePrefix());
    }
    return handler;
  }

}
