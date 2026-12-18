import './styles.css';
import { ClauseGateInspector } from './app.js';

const mountNode = document.getElementById('app');
if (mountNode) {
  const inspector = new ClauseGateInspector(mountNode);
  void inspector.init();
}
