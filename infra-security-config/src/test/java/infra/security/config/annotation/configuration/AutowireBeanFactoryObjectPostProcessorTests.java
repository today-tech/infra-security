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

package infra.security.config.annotation.configuration;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.MockedStatic;
import org.mockito.Mockito;

import java.lang.reflect.Modifier;

import infra.aop.framework.ProxyFactory;
import infra.aop.framework.autoproxy.BeanNameAutoProxyCreator;
import infra.aop.support.NameMatchMethodPointcutAdvisor;
import infra.beans.factory.BeanClassLoaderAware;
import infra.beans.factory.BeanFactoryAware;
import infra.beans.factory.DisposableBean;
import infra.beans.factory.SmartInitializingSingleton;
import infra.beans.factory.annotation.Autowired;
import infra.beans.factory.config.AutowireCapableBeanFactory;
import infra.context.ApplicationContextAware;
import infra.context.ApplicationEventPublisherAware;
import infra.context.EnvironmentAware;
import infra.context.MessageSourceAware;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.core.NativeDetector;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatException;
import static org.mockito.ArgumentMatchers.isNotNull;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * @author Rob Winch
 */
@ExtendWith(InfraTestContextExtension.class)
public class AutowireBeanFactoryObjectPostProcessorTests {

  public final InfraTestContext infra = new InfraTestContext(this);

  @Autowired
  private ObjectPostProcessor<Object> objectObjectPostProcessor;

  @Test
  public void postProcessWhenApplicationContextAwareThenAwareInvoked() {
    this.infra.register(Config.class).autowire();
    ApplicationContextAware toPostProcess = mock(ApplicationContextAware.class);
    this.objectObjectPostProcessor.postProcess(toPostProcess);
    verify(toPostProcess).setApplicationContext(isNotNull());
  }

  @Test
  public void postProcessWhenApplicationEventPublisherAwareThenAwareInvoked() {
    this.infra.register(Config.class).autowire();
    ApplicationEventPublisherAware toPostProcess = mock(ApplicationEventPublisherAware.class);
    this.objectObjectPostProcessor.postProcess(toPostProcess);
    verify(toPostProcess).setApplicationEventPublisher(isNotNull());
  }

  @Test
  public void postProcessWhenBeanClassLoaderAwareThenAwareInvoked() {
    this.infra.register(Config.class).autowire();
    BeanClassLoaderAware toPostProcess = mock(BeanClassLoaderAware.class);
    this.objectObjectPostProcessor.postProcess(toPostProcess);
    verify(toPostProcess).setBeanClassLoader(isNotNull());
  }

  @Test
  public void postProcessWhenBeanFactoryAwareThenAwareInvoked() {
    this.infra.register(Config.class).autowire();
    BeanFactoryAware toPostProcess = mock(BeanFactoryAware.class);
    this.objectObjectPostProcessor.postProcess(toPostProcess);
    verify(toPostProcess).setBeanFactory(isNotNull());
  }

  @Test
  public void postProcessWhenEnvironmentAwareThenAwareInvoked() {
    this.infra.register(Config.class).autowire();
    EnvironmentAware toPostProcess = mock(EnvironmentAware.class);
    this.objectObjectPostProcessor.postProcess(toPostProcess);
    verify(toPostProcess).setEnvironment(isNotNull());
  }

  @Test
  public void postProcessWhenMessageSourceAwareThenAwareInvoked() {
    this.infra.register(Config.class).autowire();
    MessageSourceAware toPostProcess = mock(MessageSourceAware.class);
    this.objectObjectPostProcessor.postProcess(toPostProcess);
    verify(toPostProcess).setMessageSource(isNotNull());
  }

  @Test
  public void postProcessWhenDisposableBeanThenAwareInvoked() throws Exception {
    this.infra.register(Config.class).autowire();
    DisposableBean toPostProcess = mock(DisposableBean.class);
    this.objectObjectPostProcessor.postProcess(toPostProcess);
    this.infra.getContext().close();
    verify(toPostProcess).destroy();
  }

  @Test
  public void postProcessWhenSmartInitializingSingletonThenAwareInvoked() {
    this.infra.register(Config.class, SmartConfig.class).autowire();
    SmartConfig config = this.infra.getContext().getBean(SmartConfig.class);
    verify(config.toTest).afterSingletonsInstantiated();
  }

  @Test
  // SEC-2382
  public void autowireBeanFactoryWhenBeanNameAutoProxyCreatorThenWorks() {
    this.infra.register(WithBeanNameAutoProxyCreatorConfig.class).autowire();
    MyAdvisedBean bean = this.infra.getContext().getBean(MyAdvisedBean.class);
    assertThat(bean.doStuff()).isEqualTo("null");
  }

  @Test
  void postProcessWhenObjectIsCgLibProxyAndInNativeImageThenUseExistingBean() {
    try (MockedStatic<NativeDetector> detector = Mockito.mockStatic(NativeDetector.class)) {
      given(NativeDetector.inNativeImage()).willReturn(true);

      ProxyFactory proxyFactory = new ProxyFactory(new MyClass());
      proxyFactory.setProxyTargetClass(!Modifier.isFinal(MyClass.class.getModifiers()));
      MyClass myClass = (MyClass) proxyFactory.getProxy();

      this.infra.register(Config.class, myClass.getClass()).autowire();
      this.infra.getContext().getBean(myClass.getClass()).setIdentifier("0000");

      MyClass postProcessed = this.objectObjectPostProcessor.postProcess(myClass);
      assertThat(postProcessed.getIdentifier()).isEqualTo("0000");
    }
  }

  @Test
  void postProcessWhenObjectIsCgLibProxyAndInNativeImageAndBeanDoesNotExistsThenIllegalStateException() {
    try (MockedStatic<NativeDetector> detector = Mockito.mockStatic(NativeDetector.class)) {
      given(NativeDetector.inNativeImage()).willReturn(true);

      ProxyFactory proxyFactory = new ProxyFactory(new MyClass());
      proxyFactory.setProxyTargetClass(!Modifier.isFinal(MyClass.class.getModifiers()));
      MyClass myClass = (MyClass) proxyFactory.getProxy();

      this.infra.register(Config.class).autowire();

      assertThatException().isThrownBy(() -> this.objectObjectPostProcessor.postProcess(myClass))
              .havingRootCause()
              .isInstanceOf(IllegalStateException.class)
              .withMessage(
                      """
                              Failed to resolve an unique bean (single or primary) of type [class infra.security.config.annotation.configuration.AutowireBeanFactoryObjectPostProcessorTests$MyClass$$Infra$$0] from the BeanFactory.
                              Because the object is a CGLIB Proxy, a raw bean cannot be initialized during runtime in a native image.
                              """);
    }
  }

  static class MyClass {

    private String identifier = "1234";

    String getIdentifier() {
      return this.identifier;
    }

    void setIdentifier(String identifier) {
      this.identifier = identifier;
    }

  }

  @Configuration
  static class Config {

    @Bean
    ObjectPostProcessor objectPostProcessor(AutowireCapableBeanFactory beanFactory) {
      return new AutowireBeanFactoryObjectPostProcessor(beanFactory);
    }

  }

  @Configuration
  static class SmartConfig {

    SmartInitializingSingleton toTest = mock(SmartInitializingSingleton.class);

    @Autowired
    void configure(ObjectPostProcessor<Object> p) {
      p.postProcess(this.toTest);
    }

  }

  @Configuration
  static class WithBeanNameAutoProxyCreatorConfig {

    @Bean
    static BeanNameAutoProxyCreator autoProxy() {
      BeanNameAutoProxyCreator creator = new BeanNameAutoProxyCreator();
      creator.setBeanNames("myBean");
      creator.setInterceptorNames("interceptor");
      return creator;
    }

    @Bean
    MyAdvisedBean myBean() {
      return new MyAdvisedBean();
    }

    @Bean
    AroundMethodInterceptor interceptor() {
      return new AroundMethodInterceptor();
    }

    @Bean
    NameMatchMethodPointcutAdvisor pointcutAdvisor(AroundMethodInterceptor interceptor) {
      NameMatchMethodPointcutAdvisor advisor = new NameMatchMethodPointcutAdvisor(interceptor);
      advisor.setMappedName("doStuff");
      return advisor;
    }

    @Bean
    ObjectPostProcessor objectPostProcessor(AutowireCapableBeanFactory beanFactory) {
      return new AutowireBeanFactoryObjectPostProcessor(beanFactory);
    }

    @Autowired
    void configure(ObjectPostProcessor<Object> p) {
      p.postProcess(new Object());
    }

  }

}
