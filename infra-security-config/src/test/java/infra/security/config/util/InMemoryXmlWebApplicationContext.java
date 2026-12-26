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

package infra.security.config.util;

import java.io.IOException;

import infra.beans.BeansException;
import infra.beans.factory.support.StandardBeanFactory;
import infra.beans.factory.xml.XmlBeanDefinitionReader;
import infra.context.ApplicationContext;
import infra.context.support.AbstractRefreshableApplicationContext;
import infra.core.io.Resource;
import infra.security.util.InMemoryResource;

/**
 * @author Joe Grandja
 */
public class InMemoryXmlWebApplicationContext extends AbstractRefreshableApplicationContext {

  private Resource inMemoryXml;

  public InMemoryXmlWebApplicationContext(String xml) {
    this(xml, InMemoryXmlApplicationContext.INFRA_SECURITY_VERSION, null);
  }

  public InMemoryXmlWebApplicationContext(String xml, ApplicationContext parent) {
    this(xml, InMemoryXmlApplicationContext.INFRA_SECURITY_VERSION, parent);
  }

  public InMemoryXmlWebApplicationContext(String xml, String secVersion, ApplicationContext parent) {
    String fullXml = InMemoryXmlApplicationContext.BEANS_OPENING + secVersion + ".xsd'>\n" + xml
            + InMemoryXmlApplicationContext.BEANS_CLOSE;
    this.inMemoryXml = new InMemoryResource(fullXml);
    setAllowBeanDefinitionOverriding(true);
    setParent(parent);
  }

  @Override
  protected void loadBeanDefinitions(StandardBeanFactory beanFactory) throws BeansException, IOException {
    XmlBeanDefinitionReader reader = new XmlBeanDefinitionReader(beanFactory);
    reader.loadBeanDefinitions(new Resource[] { this.inMemoryXml });
  }

}
