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

package infra.security.config.annotation.web.configuration;

import infra.beans.BeansException;
import infra.context.ApplicationContext;
import infra.context.ApplicationContextAware;
import infra.context.expression.BeanFactoryResolver;
import infra.expression.BeanResolver;
import infra.security.core.annotation.AnnotationTemplateExpressionDefaults;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.web.method.annotation.AuthenticationPrincipalArgumentResolver;
import infra.security.web.method.annotation.CsrfTokenArgumentResolver;
import infra.security.web.method.annotation.CurrentSecurityContextArgumentResolver;
import infra.web.config.annotation.WebMvcConfigurer;
import infra.web.handler.method.ParameterResolvingStrategies;

/**
 * @author Rob Winch
 * @author Dan Zheng
 */
class WebMvcSecurityConfiguration implements WebMvcConfigurer, ApplicationContextAware {

  private BeanResolver beanResolver;

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
          .getContextHolderStrategy();

  private AnnotationTemplateExpressionDefaults templateDefaults;

  @Override
  public void configureParameterResolving(ParameterResolvingStrategies customizedStrategies) {
    AuthenticationPrincipalArgumentResolver authenticationPrincipalResolver = new AuthenticationPrincipalArgumentResolver();
    authenticationPrincipalResolver.setBeanResolver(this.beanResolver);
    authenticationPrincipalResolver.setSecurityContextHolderStrategy(this.securityContextHolderStrategy);
    authenticationPrincipalResolver.setTemplateDefaults(this.templateDefaults);
    customizedStrategies.add(authenticationPrincipalResolver);
    CurrentSecurityContextArgumentResolver currentSecurityContextArgumentResolver = new CurrentSecurityContextArgumentResolver();
    currentSecurityContextArgumentResolver.setBeanResolver(this.beanResolver);
    currentSecurityContextArgumentResolver.setSecurityContextHolderStrategy(this.securityContextHolderStrategy);
    currentSecurityContextArgumentResolver.setTemplateDefaults(this.templateDefaults);
    customizedStrategies.add(currentSecurityContextArgumentResolver);
    customizedStrategies.add(new CsrfTokenArgumentResolver());
  }

  @Override
  public void setApplicationContext(ApplicationContext applicationContext) throws BeansException {
    this.beanResolver = new BeanFactoryResolver(applicationContext.getAutowireCapableBeanFactory());
    if (applicationContext.getBeanNamesForType(SecurityContextHolderStrategy.class).length == 1) {
      this.securityContextHolderStrategy = applicationContext.getBean(SecurityContextHolderStrategy.class);
    }
    if (applicationContext.getBeanNamesForType(AnnotationTemplateExpressionDefaults.class).length == 1) {
      this.templateDefaults = applicationContext.getBean(AnnotationTemplateExpressionDefaults.class);
    }
  }

}
