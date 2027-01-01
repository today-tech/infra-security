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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.config.annotation.method.configuration;

import org.jspecify.annotations.Nullable;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import infra.beans.factory.InitializationBeanPostProcessor;
import infra.beans.factory.config.BeanDefinition;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Role;
import infra.core.Ordered;
import infra.http.HttpEntity;
import infra.http.ResponseEntity;
import infra.security.access.AccessDeniedException;
import infra.security.authorization.method.AuthorizationAdvisorProxyFactory;
import infra.security.web.WebAttributes;
import infra.security.web.access.AccessDeniedHandler;
import infra.security.web.util.ThrowableAnalyzer;
import infra.web.HandlerExceptionHandler;
import infra.web.ServerHttpExchange;
import infra.web.handler.CompositeHandlerExceptionHandler;
import infra.web.handler.SimpleHandlerExceptionHandler;
import infra.web.util.WebUtils;
import infra.web.view.ModelAndView;
import infra.web.view.View;

@Configuration
class AuthorizationProxyWebConfiguration {

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  AuthorizationAdvisorProxyFactory.TargetVisitor webTargetVisitor() {
    return new WebTargetVisitor();
  }

  // @EnableWebMvc does not delegate extendExceptionHandlers. Insert the resolver
  // after application exception handlers and before MVC's default error responses.
  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static InitializationBeanPostProcessor methodSecurityExceptionHandlerPostProcessor() {
    return new InitializationBeanPostProcessor() {
      @Override
      public Object postProcessAfterInitialization(Object bean, String beanName) {
        if (HandlerExceptionHandler.BEAN_NAME.equals(beanName) && bean instanceof CompositeHandlerExceptionHandler handlers) {
          return withAccessDeniedResolver(handlers);
        }
        return bean;
      }
    };
  }

  private static CompositeHandlerExceptionHandler withAccessDeniedResolver(CompositeHandlerExceptionHandler composite) {
    List<HandlerExceptionHandler> handlers = composite.getExceptionHandlers();
    if (handlers == null) {
      return composite;
    }
    for (int i = 0; i < handlers.size(); i++) {
      if (handlers.get(i) instanceof SimpleHandlerExceptionHandler) {
        var delegates = new ArrayList<>(handlers);
        delegates.add(i, new AccessDeniedExceptionResolver());
        var result = new CompositeHandlerExceptionHandler(delegates);
        result.setOrder(composite.getOrder());
        return result;
      }
    }
    return composite;
  }

  static class WebTargetVisitor implements AuthorizationAdvisorProxyFactory.TargetVisitor, Ordered {

    private static final int DEFAULT_ORDER = 100;

    @Override
    public Object visit(AuthorizationAdvisorProxyFactory proxyFactory, Object target) {
      if (target instanceof ResponseEntity<?> entity) {
        return new ResponseEntity<>(proxyFactory.proxy(entity.getBody()), entity.getHeaders(),
                entity.getStatusCode());
      }
      if (target instanceof HttpEntity<?> entity) {
        return new HttpEntity<>(proxyFactory.proxy(entity.getBody()), entity.getHeaders());
      }
      if (target instanceof ModelAndView mav) {
        View view = mav.getView();
        String viewName = mav.getViewName();
        Map<String, Object> model = proxyFactory.proxy(mav.getModel());
        ModelAndView proxied = (view != null) ? new ModelAndView(view, model)
                : new ModelAndView(viewName, model);
        proxied.setStatus(mav.getStatus());
        return proxied;
      }
      return null;
    }

    @Override
    public int getOrder() {
      return DEFAULT_ORDER;
    }

  }

  static class AccessDeniedExceptionResolver implements HandlerExceptionHandler {

    final ThrowableAnalyzer throwableAnalyzer = new ThrowableAnalyzer();

    @Override
    public @Nullable Object handleException(ServerHttpExchange context, Throwable exception, @Nullable Object handler)
            throws Exception {
      if (context.isCommitted() || !(context.getAttribute(WebAttributes.ACCESS_DENIED_HANDLER) instanceof AccessDeniedHandler delegate)) {
        return null;
      }
      Throwable[] causeChain = this.throwableAnalyzer.determineCauseChain(exception);
      Throwable denied = this.throwableAnalyzer.getFirstThrowableOfType(AccessDeniedException.class, causeChain);
      if (!(denied instanceof AccessDeniedException accessDenied)) {
        return null;
      }
      context.removeAttribute(WebUtils.ERROR_EXCEPTION_ATTRIBUTE);
      delegate.handle(context, accessDenied);
      return NONE_RETURN_VALUE;
    }

  }

}
