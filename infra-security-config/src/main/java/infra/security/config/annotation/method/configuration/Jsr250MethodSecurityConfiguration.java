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

import java.util.function.Supplier;

import infra.aop.AopInfrastructureBean;
import infra.aop.Pointcut;
import infra.beans.factory.ObjectProvider;
import infra.beans.factory.annotation.Autowired;
import infra.beans.factory.config.BeanDefinition;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.ImportAware;
import infra.context.annotation.Role;
import infra.core.type.AnnotationMetadata;
import infra.security.access.hierarchicalroles.RoleHierarchy;
import infra.security.authorization.AuthoritiesAuthorizationManager;
import infra.security.authorization.AuthorizationEventPublisher;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.method.AuthorizationManagerBeforeMethodInterceptor;
import infra.security.authorization.method.Jsr250AuthorizationManager;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.core.GrantedAuthorityDefaults;
import infra.security.core.context.SecurityContextHolderStrategy;

/**
 * {@link Configuration} for enabling JSR-250 INFRA Security Method Security.
 *
 * @author Evgeniy Cheban
 * @author Josh Cummings
 * @see EnableMethodSecurity
 */
@Configuration(value = "_jsr250MethodSecurityConfiguration", proxyBeanMethods = false)
@Role(BeanDefinition.ROLE_INFRASTRUCTURE)
final class Jsr250MethodSecurityConfiguration implements ImportAware, AopInfrastructureBean {

  private static final Pointcut pointcut = AuthorizationManagerBeforeMethodInterceptor.jsr250().getPointcut();

  private final Jsr250AuthorizationManager authorizationManager = new Jsr250AuthorizationManager();

  private final AuthorizationManagerBeforeMethodInterceptor methodInterceptor;

  Jsr250MethodSecurityConfiguration(
          ObjectProvider<ObjectPostProcessor<AuthorizationManager<MethodInvocation>>> postProcessors) {
    ObjectPostProcessor<AuthorizationManager<MethodInvocation>> postProcessor = postProcessors
            .getIfUnique(ObjectPostProcessor::identity);
    AuthorizationManager<MethodInvocation> manager = postProcessor.postProcess(this.authorizationManager);
    this.methodInterceptor = AuthorizationManagerBeforeMethodInterceptor.jsr250(manager);
  }

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static MethodInterceptor jsr250AuthorizationMethodInterceptor(
          ObjectProvider<Jsr250MethodSecurityConfiguration> _jsr250MethodSecurityConfiguration) {
    Supplier<AuthorizationManagerBeforeMethodInterceptor> supplier = () -> {
      Jsr250MethodSecurityConfiguration configuration = _jsr250MethodSecurityConfiguration.get();
      return configuration.methodInterceptor;
    };
    return new DeferringMethodInterceptor<>(pointcut, supplier);
  }

  @Override
  public void setImportMetadata(AnnotationMetadata importMetadata) {
    EnableMethodSecurity annotation = importMetadata.getAnnotations().get(EnableMethodSecurity.class).synthesize();
    this.methodInterceptor.setOrder(this.methodInterceptor.getOrder() + annotation.offset());
  }

  @Autowired(required = false)
  void setGrantedAuthorityDefaults(GrantedAuthorityDefaults defaults) {
    this.authorizationManager.setRolePrefix(defaults.getRolePrefix());
  }

  @Autowired(required = false)
  void setRoleHierarchy(RoleHierarchy roleHierarchy) {
    AuthoritiesAuthorizationManager authoritiesAuthorizationManager = new AuthoritiesAuthorizationManager();
    authoritiesAuthorizationManager.setRoleHierarchy(roleHierarchy);
    this.authorizationManager.setAuthoritiesAuthorizationManager(authoritiesAuthorizationManager);
  }

  @Autowired(required = false)
  void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    this.methodInterceptor.setSecurityContextHolderStrategy(securityContextHolderStrategy);
  }

  @Autowired(required = false)
  void setEventPublisher(AuthorizationEventPublisher eventPublisher) {
    this.methodInterceptor.setAuthorizationEventPublisher(eventPublisher);
  }

}
